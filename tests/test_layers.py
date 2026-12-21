import asyncio
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from asir import (Asir, AttackMode, BusyError, ChallengeManager, Config, GCRALimiter, KeyPool,
                  LeakyBucket, NoKeyAvailable, RoboticDetector, SlidingWindowLimiter, analyze, sanitize)
from asir import security


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t
    def __call__(self):
        return self.t
    def advance(self, s):
        self.t += s


def cfg(**kw):
    base = dict(db_path=None, backoff_base=0.001, backoff_max=0.01)
    base.update(kw)
    return Config(**base).validate()


class AlgorithmTests(unittest.TestCase):
    def test_all_algorithms_block_then_recover(self):
        for make in (lambda c: SlidingWindowLimiter(3, 3, clock=c),
                     lambda c: GCRALimiter(1, 3, clock=c),
                     lambda c: LeakyBucket(3, 1, clock=c)):
            c = Clock()
            rl = make(c)
            results = [rl.allow("u")[0] for _ in range(5)]
            self.assertEqual(results[:3], [True] * 3, make)
            self.assertFalse(results[4], make)
            ok, wait = rl.allow("u")
            self.assertGreater(wait, 0)
            c.advance(wait + 0.01)
            self.assertTrue(rl.allow("u")[0], make)

    def test_algorithm_selectable_in_guard(self):
        for kind in ("token_bucket", "gcra", "leaky_bucket", "sliding_window"):
            g = Asir(cfg(user_algorithm=kind, user_capacity=2, user_refill_per_sec=0.01,
                         strike_threshold=50, robotic_check=False))
            self.assertTrue(g.check(1) and g.check(1))
            self.assertEqual(g.check(1).reason, "rate_limited", kind)


class ContentTests(unittest.TestCase):
    def test_sanitize_defeats_zero_width(self):
        self.assertEqual(sanitize("he\u200bl\u200blo  world"), "hello world")

    def test_spam_scoring(self):
        self.assertGreaterEqual(analyze("http://a.com http://b.com http://c.com http://d.com").score, 2)
        self.assertEqual(analyze("hello there").score, 0)

    def test_zero_width_cannot_bypass_duplicates(self):
        g = Asir(cfg(user_capacity=100, dup_limit=1, robotic_check=False))
        self.assertTrue(g.check(1, "buy now"))
        self.assertEqual(g.check(1, "buy\u200b now").reason, "duplicate")

    def test_spam_blocked(self):
        g = Asir(cfg(user_capacity=100))
        self.assertEqual(g.check(1, "@aaaa @bbbb @cccc @dddd @eeee @ffff @gggg").reason, "spam")

    def test_robotic_timing(self):
        c = Clock()
        det = RoboticDetector(clock=c)
        flags = []
        for _ in range(10):
            flags.append(det.observe("bot"))
            c.advance(1.0)
        self.assertTrue(flags[-1])
        det2, c2, out = RoboticDetector(clock=Clock()), None, []
        gaps = [0.4, 2.1, 0.9, 3.3, 1.2, 0.7, 2.8, 1.5, 0.6]
        c3 = Clock(); det3 = RoboticDetector(clock=c3)
        for gap in gaps:
            out.append(det3.observe("human")); c3.advance(gap)
        self.assertFalse(any(out))


class ChallengeTests(unittest.TestCase):
    def solve(self, q):
        expr = q.split(":")[1].split("=")[0].strip()
        return str(eval(expr))

    def test_low_reputation_user_must_pass_challenge(self):
        g = Asir(cfg(user_capacity=100, strike_threshold=50, dup_limit=100, spam_block_score=1))
        for _ in range(3):
            g.check(1, "@aaaa @bbbb @cccc @dddd @eeee @ffff @gggg")   # spam strikes burn reputation
        v = g.check(1, "hello")
        self.assertEqual(v.reason, "challenge_required")
        self.assertTrue(v.challenge)
        self.assertEqual(g.check(1, "hello").reason, "challenge_failed")
        self.assertEqual(g.check(1, self.solve(v.challenge)).reason, "verified")
        self.assertTrue(g.check(1, "hello again"))                    # verified now

    def test_failed_attempts_ban(self):
        g = Asir(cfg(challenge_attempts=2))
        g.reputation.bad("7", 40)
        v = g.check(7, "hi")
        self.assertEqual(v.reason, "challenge_required")
        g.check(7, "nope")
        res = g.check(7, "nope again")
        self.assertEqual(res.reason, "banned")

    def test_persian_digits(self):
        c = Clock()
        cm = ChallengeManager(cfg(), c)
        q = cm.issue("u")
        ans = self.solve(q).translate(str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹"))
        self.assertEqual(cm.verify("u", ans), "ok")


class AttackTests(unittest.TestCase):
    def test_attack_mode_on_and_off_and_challenges_newcomers_only(self):
        c = Clock(1000.0)
        conf = cfg(attack_min_requests=20, attack_trigger_rps=1000, attack_blocked_ratio=0.5,
                   attack_cooldown=5, attack_window=10, strike_threshold=1000,
                   user_capacity=1, user_refill_per_sec=0.0001, robotic_check=False)
        g = Asir(conf, clock=c, mono=c)
        events = []
        g.on("attack_started", lambda **k: events.append("start"))
        g.on("attack_ended", lambda **k: events.append("end"))
        self.assertTrue(g.check("old"))                    # established before the attack
        c.advance(5)
        for i in range(40):
            g.check(f"flood{i % 2}")                       # mostly blocked -> attack
        self.assertTrue(g.attack.active)
        self.assertEqual(events, ["start"])
        self.assertEqual(g.check("newcomer").reason, "challenge_required")
        self.assertNotEqual(g.check("old").reason, "challenge_required")
        for k in ("v1", "v2"):                             # verified users keep calm traffic flowing
            g.challenges._verified[k] = c() + 10_000
        c.advance(11)
        self.assertTrue(g.check("v1"))                     # calm begins
        c.advance(6)
        self.assertTrue(g.check("v2"))
        self.assertFalse(g.attack.active)
        self.assertEqual(events, ["start", "end"])


class SecurityTests(unittest.TestCase):
    def test_telegram_checks(self):
        self.assertTrue(security.verify_telegram_secret("abc", "abc"))
        self.assertFalse(security.verify_telegram_secret("abd", "abc"))
        self.assertFalse(security.verify_telegram_secret(None, "abc"))
        self.assertTrue(security.is_telegram_ip("149.154.167.50"))
        self.assertFalse(security.is_telegram_ip("8.8.8.8"))
        self.assertFalse(security.is_telegram_ip("garbage"))

    def test_hmac_and_replay(self):
        body = b'{"a":1}'
        h = security.sign("s3cret", body, ts=1000, nonce="n1")
        nc = security.NonceCache()
        self.assertEqual(security.verify("s3cret", body, h, nonces=nc, now=1010), (True, "ok"))
        self.assertEqual(security.verify("s3cret", body, h, nonces=nc, now=1010), (False, "replay"))
        h2 = security.sign("s3cret", body, ts=1000, nonce="n2")
        self.assertEqual(security.verify("s3cret", body, h2, now=5000), (False, "stale"))
        self.assertEqual(security.verify("wrong", body, h2, now=1000), (False, "bad_signature"))
        self.assertEqual(security.verify("s3cret", body, {}, now=1000), (False, "missing_headers"))

    def test_update_deduper(self):
        d = security.UpdateDeduper()
        self.assertFalse(d.seen(5))
        self.assertTrue(d.seen(5))


class KeyPoolTests(unittest.IsolatedAsyncioTestCase):
    async def test_failover_on_429_and_revoked_key(self):
        c = Clock()
        pool = KeyPool(["key-AAAAAAAAAAAA", "key-BBBBBBBBBBBB", "key-CCCCCCCCCCCC"], clock=c)
        class RL(Exception):
            retry_after = 30
        class Unauth(Exception):
            status = 401
        used = []
        async def api(api_key):
            used.append(api_key)
            if api_key.endswith("A" * 12):
                raise RL()
            if api_key.endswith("B" * 12):
                raise Unauth()
            return "ok:" + api_key[-3:]
        self.assertEqual(await pool.call(api), "ok:CCC")
        st = pool.stats()
        self.assertTrue(any(v["dead"] for v in st.values()))
        self.assertTrue(any(v["cooldown"] > 0 for v in st.values()))
        self.assertNotIn("AAAAAAAAAAAA", str(st))       # keys are masked

    def test_no_key(self):
        pool = KeyPool(["k" * 12])
        pool.kill("k" * 12)
        with self.assertRaises(NoKeyAvailable):
            pool.acquire()


class RunTests(unittest.IsolatedAsyncioTestCase):
    async def test_cache_saves_tokens(self):
        g = Asir(cfg(user_daily_tokens=1000))
        calls = []
        async def llm():
            calls.append(1)
            return "answer"
        for _ in range(3):
            self.assertEqual(await g.run(1, llm, est_tokens=300, cache_key="q1"), "answer")
        self.assertEqual(len(calls), 1)
        self.assertEqual(g.budget.used("1"), 300)

    async def test_per_user_concurrency(self):
        g = Asir(cfg(user_concurrency=1, out_target_capacity=100, out_global_capacity=100,
                     out_global_refill_per_sec=100))
        gate = asyncio.Event()
        async def slow():
            await gate.wait()
            return 1
        t = asyncio.create_task(g.run(1, slow))
        await asyncio.sleep(0.01)
        with self.assertRaises(BusyError):
            await g.run(1, slow)
        gate.set()
        await t
        self.assertEqual(await g.run(1, slow), 1)       # slot released

    def test_metrics_and_events(self):
        g = Asir(cfg(user_capacity=1, user_refill_per_sec=0.001, strike_threshold=100,
                     robotic_check=False))
        seen = []
        g.on("blocked", lambda user, reason: seen.append(reason))
        g.check(1); g.check(1)
        text = g.metrics_text()
        self.assertIn('asir_events_total{event="blocked:rate_limited"} 1', text)
        self.assertEqual(seen, ["rate_limited"])


if __name__ == "__main__":
    unittest.main()
