"""The Asir facade: one object that wires every defence layer together."""
from __future__ import annotations

import threading
import time
from collections import Counter, OrderedDict
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from .abuse import AbuseDetector
from .algorithms import make_limiter
from .anomaly import RoboticDetector
from .attack import AttackMode
from .budget import Budget, BudgetExceeded, estimate_tokens
from .cache import TTLCache
from .challenge import ChallengeManager
from .config import Config
from .limiter import RateLimiter
from .reputation import Reputation
from .security import NonceCache, UpdateDeduper
from .shield import OutputReport, Shield, ShieldReport, strip_hidden
from .spam import analyze, sanitize
from .storage import Storage
from .upstream import UpstreamGuard


class BusyError(Exception):
    """The user already has the maximum number of calls in flight."""


@dataclass
class Verdict:
    allowed: bool
    reason: str = "ok"
    retry_after: float = 0.0
    notify: bool = False             # True => OK to tell the user (throttled by notice_cooldown)
    challenge: Optional[str] = None  # question to show when reason == "challenge_required"
    risk: float = 0.0                # jailbreak score of an *allowed* message (0 = clean)
    flags: tuple = ()                # which shield rules fired (for logging / routing to a stricter prompt)

    def __bool__(self) -> bool:
        return self.allowed


class Asir:
    def __init__(self, config: Optional[Config] = None, *, storage: Optional[Storage] = None,
                 clock: Callable[[], float] = time.time,
                 mono: Callable[[], float] = time.monotonic):
        self.cfg = (config or Config()).validate()
        c = self.cfg
        self._clock, self._mono = clock, mono
        self.storage = storage or Storage(c.db_path)
        self.user_rl = make_limiter(c.user_algorithm, c.user_capacity, c.user_refill_per_sec, c.max_keys, mono)
        self.global_rl = RateLimiter(c.global_capacity, c.global_refill_per_sec, 4, mono)
        self.abuse = AbuseDetector(c, self.storage, clock)
        self.budget = Budget(c, self.storage, clock)
        self.upstream = UpstreamGuard(c, mono)
        self.reputation = Reputation(max_keys=c.max_keys)
        self.challenges = ChallengeManager(c, mono)
        self.attack = AttackMode(c, mono)
        self.robotic = RoboticDetector(max_keys=c.max_keys, clock=mono)
        self.cache = TTLCache(c.cache_ttl, c.cache_max, mono)
        self.shield = Shield(warn_score=c.jailbreak_warn_score, block_score=c.jailbreak_block_score,
                             cumulative_block=c.jailbreak_cumulative_block,
                             decay_seconds=c.jailbreak_decay_seconds,
                             max_scan_chars=c.jailbreak_max_scan_chars, max_keys=c.max_keys, clock=mono)
        self.dedupe = UpdateDeduper()
        self.nonces = NonceCache()
        self._notices: "OrderedDict[str, float]" = OrderedDict()
        self._first_seen: "OrderedDict[str, float]" = OrderedDict()
        self._inflight: Counter = Counter()
        self._hooks: Dict[str, List[Callable]] = {}
        self._lock = threading.Lock()
        self._stats: Counter = Counter()

    # ------------------------------------------------------------------ events
    def on(self, event: str, fn: Callable[..., Any]) -> None:
        """Events: blocked, banned, jailbreak, jailbreak_warning, output_leak, challenge_passed, attack_started, attack_ended."""
        self._hooks.setdefault(event, []).append(fn)

    def _emit(self, event: str, **data: Any) -> None:
        for fn in self._hooks.get(event, []):
            try:
                fn(**data)
            except Exception:
                pass

    # ------------------------------------------------------------------ incoming
    def check(self, user_id: Any, text: Optional[str] = None, cost: int = 0) -> Verdict:
        """Decide whether to process this request. Cheap: no network, no awaits."""
        key = str(user_id)
        if key in self.cfg.allowlist:
            self._stats["allowed"] += 1
            return Verdict(True)
        verdict = self._check(key, text, cost)
        change = self.attack.record(bool(verdict) or verdict.reason in ("verified",))
        if change:
            self._emit(f"attack_{change}", stats=self.stats())
        if verdict:
            self.reputation.good(key)
        return verdict

    def _check(self, key: str, text: Optional[str], cost: int) -> Verdict:
        cfg = self.cfg
        remaining = self.abuse.banned(key)
        if remaining > 0:
            return self._deny("banned", remaining, notify=False, key=key)
        first_seen = self._touch_seen(key)

        if cfg.challenge_enabled:
            if self.challenges.pending(key):
                if text is None:
                    return self._deny("challenge_required", cfg.challenge_ttl, notify=False, key=key)
                res = self.challenges.verify(key, text)
                if res == "ok":
                    self.reputation.good(key, 30)
                    self._emit("challenge_passed", user=key)
                    return Verdict(False, "verified", notify=True)
                if res == "wrong":
                    return self._deny("challenge_failed", 0.0, notify=True, key=key)
                if res == "failed":
                    self.reputation.bad(key, 30)
                    return self._deny("banned", self.abuse.ban(key, reason="challenge_failed"),
                                      notify=True, key=key)
            if self._needs_challenge(key, first_seen):
                q = self.challenges.issue(key)
                self._stats["challenges_issued"] += 1
                return Verdict(False, "challenge_required", cfg.challenge_ttl, notify=True, challenge=q)

        risk, flags = 0.0, ()
        if text is not None:
            if len(text) > cfg.max_text_len:
                return self._violation(key, "too_long", 0.0)
            if cfg.jailbreak_check:
                rep = self.shield.observe(key, text)
                if rep.blocked:
                    return self._jailbreak(key, rep)
                if rep.suspicious:
                    risk, flags = rep.score, tuple(rep.flags)
                    self.reputation.bad(key, 3)
                    self._stats["jailbreak_warnings"] += 1
                    self._emit("jailbreak_warning", user=key, score=rep.score, flags=list(rep.flags))
            if cfg.spam_check and analyze(text, cfg.spam_max_links, cfg.spam_max_mentions).score >= cfg.spam_block_score:
                return self._violation(key, "spam", 0.0)
            if self.abuse.is_duplicate(key, sanitize(text)):
                return self._violation(key, "duplicate", cfg.dup_window)
        if cfg.robotic_check and self.robotic.observe(key):
            return self._violation(key, "robotic", 30.0)

        weight = min(2.0, float(cfg.user_capacity)) if self.attack.active else 1.0  # stricter while under attack
        ok, wait = self.user_rl.allow(key, weight)
        if not ok:
            return self._violation(key, "rate_limited", wait)
        ok, wait = self.global_rl.allow("global")
        if not ok:   # system-wide flood: shed load without punishing this user
            return self._deny("overloaded", wait, notify=self._may_notice(key), key=key)
        if cost:
            ok, reason = self.budget.can_spend(key, cost)
            if not ok:
                return self._deny(reason, self.budget.seconds_until_reset(),
                                  notify=self._may_notice(key), key=key)
        self._stats["allowed"] += 1
        return Verdict(True, risk=risk, flags=flags)

    def _touch_seen(self, key: str) -> float:
        with self._lock:
            now = self._mono()
            fs = self._first_seen.get(key)
            if fs is None:
                fs = self._first_seen[key] = now
                if len(self._first_seen) > self.cfg.max_keys:
                    self._first_seen.popitem(last=False)
            else:
                self._first_seen.move_to_end(key)
            return fs

    def _needs_challenge(self, key: str, first_seen: float) -> bool:
        if self.challenges.is_verified(key):
            return False
        if self.reputation.score(key) < self.cfg.reputation_challenge_below:
            return True
        return self.attack.active and first_seen >= self.attack.started_at

    def _violation(self, key: str, reason: str, wait: float) -> Verdict:
        self.reputation.bad(key, 10)
        banned_for = self.abuse.strike(key, reason)
        if banned_for:
            self.reputation.bad(key, 30)
            self._emit("banned", user=key, seconds=banned_for, reason=reason)
            return self._deny("banned", banned_for, notify=True, key=key)
        return self._deny(reason, wait, notify=self._may_notice(key), key=key)

    def _jailbreak(self, key: str, rep: ShieldReport) -> Verdict:
        """A blocked jailbreak / injection attempt: burn reputation, count heavy strikes, maybe ban."""
        self.reputation.bad(key, self.cfg.jailbreak_penalty)
        self._stats["jailbreak_blocked"] += 1
        for cat in rep.categories:
            self._stats[f"jailbreak:{cat}"] += 1
        self._emit("jailbreak", user=key, score=rep.score, flags=list(rep.flags),
                   categories=list(rep.categories), obfuscation=list(rep.obfuscation))
        banned_for = 0.0
        for _ in range(self.cfg.jailbreak_strikes):
            banned_for = self.abuse.strike(key, "jailbreak")
            if banned_for:
                break
        if banned_for:
            self.reputation.bad(key, 30)
            self._emit("banned", user=key, seconds=banned_for, reason="jailbreak")
            return self._deny("banned", banned_for, notify=True, key=key)
        return self._deny("jailbreak", 0.0, notify=self._may_notice(key), key=key)

    def _deny(self, reason: str, retry_after: float, notify: bool, key: str = "") -> Verdict:
        self._stats["blocked"] += 1
        self._stats[f"blocked:{reason}"] += 1
        self._emit("blocked", user=key, reason=reason)
        return Verdict(False, reason, retry_after, notify)

    def _may_notice(self, key: str) -> bool:
        """At most one reply per user per cooldown, so our 'slow down' replies can't become the flood."""
        now = self._clock()
        with self._lock:
            last = self._notices.get(key)
            if last is not None and now - last < self.cfg.notice_cooldown:
                return False
            self._notices[key] = now
            self._notices.move_to_end(key)
            if len(self._notices) > self.cfg.max_keys:
                self._notices.popitem(last=False)
            return True

    # ------------------------------------------------------------------ LLM-specific helpers
    def scan(self, text: str, *, source: str = "user") -> ShieldReport:
        """Stateless jailbreak / injection score (no bans, no memory). ``source="document"`` for RAG/web data."""
        return self.shield.scan(text, source=source)

    def protect_prompt(self, system_prompt: str, *, tag: str = "default") -> str:
        """Plant a canary in your system prompt; pair with :meth:`check_output`."""
        return self.shield.protect(system_prompt, tag=tag)

    def check_output(self, text: str, *, user_id: Any = None) -> OutputReport:
        """Detect the model leaking the canary / system prompt. Returns text safe to send."""
        rep = self.shield.scan_output(text)
        if rep.leaked:
            self._stats["output_leaks"] += 1
            self._emit("output_leak", user=str(user_id) if user_id is not None else "", reasons=list(rep.reasons))
            if user_id is not None:
                self.reputation.bad(str(user_id), 10)
        return rep

    def strip_hidden(self, text: str) -> str:
        """Remove text a human cannot see (zero-width, tag, bidi, HTML comments) before it reaches the model."""
        return strip_hidden(text)

    def fence(self, text: str, label: str = "untrusted_content") -> str:
        """Wrap third-party text before putting it in a prompt."""
        return self.shield.fence(text, label)

    # ------------------------------------------------------------------ outgoing + budget
    def _enter(self, key: str) -> None:
        with self._lock:
            if self._inflight[key] >= self.cfg.user_concurrency:
                self._stats["blocked:busy"] += 1
                raise BusyError(key)
            self._inflight[key] += 1

    def _leave(self, key: str) -> None:
        with self._lock:
            self._inflight[key] -= 1
            if self._inflight[key] <= 0:
                del self._inflight[key]

    def _precheck(self, key: str, est_tokens: int) -> None:
        if key not in self.cfg.allowlist:
            ok, reason = self.budget.can_spend(key, est_tokens)
            if not ok:
                self._deny(reason, self.budget.seconds_until_reset(), notify=False, key=key)
                raise BudgetExceeded(reason)

    async def run(self, user_id: Any, fn: Callable, *args: Any, est_tokens: int = 0,
                  usage: Optional[Callable[[Any], int]] = None, target: Optional[Any] = None,
                  cache_key: Optional[str] = None, **kwargs: Any) -> Any:
        """Call a paid/limited API on behalf of a user (cache -> concurrency -> budget -> upstream -> charge)."""
        key = str(user_id)
        if cache_key is not None:
            found, val = self.cache.get(cache_key)
            if found:
                self._stats["cache_hits"] += 1
                return val
        self._enter(key)
        try:
            self._precheck(key, est_tokens)
            result = await self.upstream.call(fn, *args, target=target, **kwargs)
            self.budget.charge(key, int(usage(result)) if usage else est_tokens)
        finally:
            self._leave(key)
        if cache_key is not None:
            self.cache.set(cache_key, result)
        return result

    def run_sync(self, user_id: Any, fn: Callable, *args: Any, est_tokens: int = 0,
                 usage: Optional[Callable[[Any], int]] = None, target: Optional[Any] = None,
                 cache_key: Optional[str] = None, **kwargs: Any) -> Any:
        key = str(user_id)
        if cache_key is not None:
            found, val = self.cache.get(cache_key)
            if found:
                self._stats["cache_hits"] += 1
                return val
        self._enter(key)
        try:
            self._precheck(key, est_tokens)
            result = self.upstream.call_sync(fn, *args, target=target, **kwargs)
            self.budget.charge(key, int(usage(result)) if usage else est_tokens)
        finally:
            self._leave(key)
        if cache_key is not None:
            self.cache.set(cache_key, result)
        return result

    # ------------------------------------------------------------------ admin / observability
    def ban(self, user_id: Any, seconds: Optional[float] = None, reason: str = "manual") -> float:
        return self.abuse.ban(str(user_id), seconds, reason)

    def unban(self, user_id: Any) -> None:
        self.abuse.unban(str(user_id))

    def stats(self) -> Dict[str, Any]:
        return {
            **dict(self._stats),
            "tracked_users": len(self.user_rl),
            "breaker": self.upstream.breaker.state,
            "under_attack": self.attack.active,
            "global_tokens_used_today": self.budget.used("__global__"),
        }

    def metrics_text(self) -> str:
        """Prometheus text exposition format."""
        lines = ["# TYPE asir_events_total counter"]
        for name, val in sorted(self._stats.items()):
            lines.append(f'asir_events_total{{event="{name}"}} {val}')
        lines += ["# TYPE asir_under_attack gauge", f"asir_under_attack {int(self.attack.active)}",
                  "# TYPE asir_tokens_used_today gauge",
                  f"asir_tokens_used_today {self.budget.used('__global__')}",
                  "# TYPE asir_breaker_open gauge",
                  f"asir_breaker_open {int(self.upstream.breaker.state != 'closed')}"]
        return "\n".join(lines) + "\n"

    def close(self) -> None:
        self.storage.close()


__all__ = ["Asir", "Verdict", "BudgetExceeded", "BusyError", "estimate_tokens"]
