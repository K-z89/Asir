"""Configuration for Asir. Every knob lives here."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, fields
from typing import Any, Dict, Optional, Set


@dataclass
class Config:
    # ---- incoming traffic (users -> your bot/service) ----
    user_capacity: float = 5            # burst size per user
    user_refill_per_sec: float = 0.5    # sustained rate per user (1 msg / 2s)
    global_capacity: float = 60         # burst size across ALL users
    global_refill_per_sec: float = 40   # sustained global rate
    max_text_len: int = 4000            # longer messages are rejected
    dup_limit: int = 3                  # identical messages allowed per window
    dup_window: float = 30.0

    user_algorithm: str = "token_bucket"  # token_bucket | gcra | leaky_bucket | sliding_window
    user_concurrency: int = 2           # max in-flight paid calls per user

    # ---- content defence ----
    spam_check: bool = True
    spam_max_links: int = 3
    spam_max_mentions: int = 5
    spam_block_score: int = 2
    robotic_check: bool = True          # perfectly regular timing = script, not human

    # ---- jailbreak / prompt-injection shield ----
    jailbreak_check: bool = True
    jailbreak_warn_score: float = 3.0       # >= : allowed, but flagged on the Verdict + reputation dent
    jailbreak_block_score: float = 5.0      # >= : blocked (one strong signature is enough)
    jailbreak_cumulative_block: float = 9.0  # decaying per-user suspicion that also blocks (split attacks)
    jailbreak_decay_seconds: float = 600.0  # half-life of that suspicion
    jailbreak_max_scan_chars: int = 20_000
    jailbreak_penalty: int = 25             # reputation burned per blocked attempt
    jailbreak_strikes: int = 2              # strikes counted per blocked attempt (-> faster escalating bans)

    # ---- human challenge + reputation + attack mode ----
    challenge_enabled: bool = True
    challenge_ttl: float = 120.0
    challenge_attempts: int = 3
    verified_ttl: float = 3600.0
    reputation_challenge_below: int = 25
    attack_enabled: bool = True
    attack_window: float = 10.0
    attack_trigger_rps: float = 50.0
    attack_blocked_ratio: float = 0.6
    attack_min_requests: int = 100
    attack_cooldown: float = 120.0

    # ---- response cache (don't pay twice for the same prompt) ----
    cache_ttl: float = 300.0
    cache_max: int = 2000

    # ---- abuse / bans ----
    strike_threshold: int = 5           # violations inside strike_window -> ban
    strike_window: float = 60.0
    ban_base_seconds: float = 60.0      # first ban length
    ban_multiplier: float = 4.0         # each repeat offence multiplies it
    ban_max_seconds: float = 86400.0
    ban_level_decay: float = 7 * 86400  # good behaviour for this long resets escalation
    notice_cooldown: float = 30.0       # at most one "you're blocked" reply per user per N sec

    # ---- token / cost budget (UTC day) ----
    user_daily_tokens: int = 20_000     # 0 = unlimited
    global_daily_tokens: int = 1_000_000  # 0 = unlimited

    # ---- outgoing traffic (you -> upstream API) ----
    out_global_capacity: float = 30
    out_global_refill_per_sec: float = 25
    out_target_capacity: float = 3      # per-target (e.g. per chat) burst
    out_target_refill_per_sec: float = 1
    max_concurrency: int = 8
    max_retries: int = 3
    backoff_base: float = 0.5
    backoff_max: float = 30.0
    max_retry_after: float = 120.0      # longer 429 waits are raised, not slept

    # ---- circuit breaker ----
    breaker_failures: int = 5
    breaker_recovery: float = 30.0

    # ---- storage / memory ----
    db_path: Optional[str] = "asir.db"  # None = in-memory only
    max_keys: int = 100_000              # LRU cap for per-user state
    allowlist: Set[str] = field(default_factory=set)  # admins: never limited

    def validate(self) -> "Config":
        positive = [
            "user_capacity", "user_refill_per_sec", "global_capacity",
            "global_refill_per_sec", "out_global_capacity",
            "out_global_refill_per_sec", "out_target_capacity",
            "out_target_refill_per_sec", "max_text_len", "dup_limit",
            "dup_window", "strike_threshold", "strike_window",
            "ban_base_seconds", "max_concurrency", "backoff_base",
            "breaker_failures", "breaker_recovery", "max_keys", "user_concurrency",
            "challenge_ttl", "challenge_attempts", "verified_ttl", "attack_window",
            "attack_trigger_rps", "attack_blocked_ratio", "attack_min_requests",
            "attack_cooldown", "cache_ttl", "cache_max", "jailbreak_warn_score",
            "jailbreak_block_score", "jailbreak_cumulative_block", "jailbreak_decay_seconds",
            "jailbreak_max_scan_chars", "jailbreak_strikes",
        ]
        if self.user_algorithm not in ("token_bucket", "gcra", "leaky_bucket", "sliding_window"):
            raise ValueError("Config.user_algorithm is not a known algorithm")
        for name in positive:
            if getattr(self, name) <= 0:
                raise ValueError(f"Config.{name} must be > 0")
        if self.jailbreak_warn_score > self.jailbreak_block_score:
            raise ValueError("Config.jailbreak_warn_score must be <= jailbreak_block_score")
        if self.jailbreak_penalty < 0:
            raise ValueError("Config.jailbreak_penalty must be >= 0")
        if self.max_retries < 0:
            raise ValueError("Config.max_retries must be >= 0")
        self.allowlist = {str(x) for x in self.allowlist}
        return self

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Config":
        known = {f.name for f in fields(cls)}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"Unknown config keys: {sorted(unknown)}")
        cfg = cls(**data)
        if "allowlist" in data:
            cfg.allowlist = set(data["allowlist"])
        return cfg.validate()

    @classmethod
    def from_json(cls, path: str) -> "Config":
        with open(path, "r", encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh))

    @classmethod
    def from_env(cls, prefix: str = "ASIR_", environ: Optional[Dict[str, str]] = None) -> "Config":
        env = os.environ if environ is None else environ
        cfg = cls()
        for f in fields(cls):
            raw = env.get(prefix + f.name.upper())
            if raw is None:
                continue
            setattr(cfg, f.name, _parse(f.name, raw, getattr(cfg, f.name)))
        return cfg.validate()


def _parse(name: str, raw: str, current: Any) -> Any:
    if name == "allowlist":
        return {x.strip() for x in raw.split(",") if x.strip()}
    if isinstance(current, bool):
        return raw.strip().lower() in ("1", "true", "yes", "on")
    if name == "db_path":
        return None if raw.strip().lower() in ("", "none", "memory") else raw
    return type(current)(raw)
