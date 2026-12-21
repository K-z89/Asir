import asyncio
import logging
import os
import sys
import tempfile
import time
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from asir import (AbuseDetector, Budget, BudgetExceeded, CircuitBreaker, CircuitOpen,
                   Config, RateLimiter, Asir, Storage, UpstreamGuard, classify, redact)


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


class LimiterTests(unittest.TestCase):
    def test_burst_then_block_then_refill(self):
        c = Clock()
        rl = RateLimiter(2, 1, clock=c)
        self.assertTrue(rl.allow("a")[0])
        self.assertTrue(rl.allow("a")[0])
        ok, wait = rl.allow("a")
        self.assertFalse(ok)
        self.assertAlmostEqual(wait, 1.0, places=2)
        c.advance(1.01)
        self.assertTrue(rl.allow("a")[0])

    def test_keys_are_isolated_and_bounded(self):
        rl = RateLimiter(1, 1, max_keys=10, clock=Clock())
        for i in range(100):
            rl.allow(f"k{i}")
        self.assertLessEqual(len(rl), 10)


class AbuseTests(unittest.TestCase):
    def test_escalating_bans(self):
        c = Clock()
        det = AbuseDetector(cfg(strike_threshold=3), Storage(None), c)
        self.assertEqual(det.strike("u", "x"), 0)
        self.assertEqual(det.strike("u", "x"), 0)
        self.assertEqual(det.strike("u", "x"), 60)
        self.assertGreater(det.banned("u"), 0)
        c.advance(61)
        self.assertEqual(det.banned("u"), 0)
        for _ in range(2):
            det.strike("u", "x")
        self.assertEqual(det.strike("u", "x"), 240)  # 60 * 4

    def test_strikes_expire(self):
        c = Clock()
        det = AbuseDetector(cfg(strike_threshold=3, strike_window=10), Storage(None), c)
        det.strike("u", "x"); det.strike("u", "x")
        c.advance(11)
        self.assertEqual(det.strike("u", "x"), 0)

    def test_duplicates(self):
        det = AbuseDetector(cfg(dup_limit=3), Storage(None), Clock())
        res = [det.is_duplicate("u", "Hello ") for _ in range(5)]
        self.assertEqual(res, [False, False, False, True, True])
        self.assertFalse(det.is_duplicate("u", "different"))

    def test_bans_persist_across_restart(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "s.db")
            c = Clock()
            st = Storage(path)
            AbuseDetector(cfg(), st, c).ban("u", 500)
            st.close()
            det2 = AbuseDetector(cfg(), Storage(path), c)
            self.assertGreater(det2.banned("u"), 0)


class BudgetTests(unittest.TestCase):
    def test_user_and_global_limits_and_daily_reset(self):
        c = Clock(86400 * 100.0)
        b = Budget(cfg(user_daily_tokens=100, global_daily_tokens=150), Storage(None), c)
        self.assertEqual(b.can_spend("a", 60), (True, "ok"))
        b.charge("a", 60)
        self.assertEqual(b.can_spend("a", 60), (False, "user_budget"))
        b.charge("b", 90)
        self.assertEqual(b.can_spend("c", 10), (False, "global_budget"))
        c.advance(86400)
        self.assertEqual(b.can_spend("a", 60), (True, "ok"))


class BreakerTests(unittest.TestCase):
    def test_open_half_open_close(self):
        c = Clock()
        br = CircuitBreaker(2, 10, c)
        br.failure(); br.failure()
        self.assertFalse(br.allow()[0])
        c.advance(11)
        self.assertTrue(br.allow()[0])      # probe
        self.assertFalse(br.allow()[0])     # only one probe at a time
        br.success()
        self.assertTrue(br.allow()[0])


class UpstreamTests(unittest.IsolatedAsyncioTestCase):
    async def test_retries_transient_errors(self):
        g = UpstreamGuard(cfg(out_global_capacity=1000, out_global_refill_per_sec=1000))
        calls = []
        async def flaky():
            calls.append(1)
            if len(calls) < 3:
                raise ConnectionError("boom")
            return "ok"
        self.assertEqual(await g.call(flaky), "ok")
        self.assertEqual(len(calls), 3)

    async def test_honors_retry_after_and_pauses_globally(self):
        g = UpstreamGuard(cfg(out_global_capacity=1000, out_global_refill_per_sec=1000))
        class RetryAfter(Exception):
            retry_after = 0.2
        calls = []
        async def api():
            calls.append(time.monotonic())
            if len(calls) == 1:
                raise RetryAfter()
            return "ok"
        t0 = time.monotonic()
        self.assertEqual(await g.call(api), "ok")
        self.assertGreaterEqual(time.monotonic() - t0, 0.19)

    async def test_fatal_not_retried(self):
        g = UpstreamGuard(cfg())
        n = []
        def bad():
            n.append(1)
            raise ValueError("bug")
        with self.assertRaises(ValueError):
            await g.call(bad)
        self.assertEqual(len(n), 1)

    async def test_breaker_opens(self):
        g = UpstreamGuard(cfg(breaker_failures=2, max_retries=0,
                              out_global_capacity=1000, out_global_refill_per_sec=1000))
        def down():
            raise ConnectionError("down")
        for _ in range(2):
            with self.assertRaises(ConnectionError):
                await g.call(down)
        with self.assertRaises(CircuitOpen):
            await g.call(down)

    def test_classify(self):
        class E(Exception):
            status = 503
        class F(Exception):
            status = 404
        self.assertEqual(classify(E())[0], "transient")
        self.assertEqual(classify(F())[0], "fatal")
        class G(Exception):
            status_code = 429
        self.assertEqual(classify(G())[0], "rate")

    def test_sync_call(self):
        g = UpstreamGuard(cfg(out_global_capacity=1000, out_global_refill_per_sec=1000))
        n = []
        def f():
            n.append(1)
            if len(n) < 2:
                raise TimeoutError()
            return 7
        self.assertEqual(g.call_sync(f), 7)


class GuardTests(unittest.IsolatedAsyncioTestCase):
    def make(self, **kw):
        c = Clock()
        base = dict(user_capacity=2, user_refill_per_sec=0.01, strike_threshold=3)
        base.update(kw)
        return Asir(cfg(**base), clock=c, mono=c), c

    def test_flood_leads_to_ban_and_single_notice(self):
        g, c = self.make()
        v = [g.check(1) for _ in range(8)]
        self.assertTrue(v[0] and v[1])
        self.assertEqual([x.reason for x in v[2:5]], ["rate_limited", "rate_limited", "banned"])
        self.assertEqual(sum(1 for x in v if x.notify), 2)   # first rate-limit notice + ban notice
        self.assertTrue(all(x.reason == "banned" and not x.notify for x in v[5:]))
        self.assertTrue(g.check(2))                          # others unaffected

    def test_allowlist_bypasses(self):
        g, _ = self.make(allowlist={"42"})
        self.assertTrue(all(g.check(42) for _ in range(50)))

    def test_too_long_and_duplicate(self):
        g, _ = self.make(user_capacity=100, max_text_len=10, dup_limit=1)
        self.assertEqual(g.check(1, "x" * 11).reason, "too_long")
        self.assertTrue(g.check(2, "hi"))
        self.assertEqual(g.check(2, "hi").reason, "duplicate")

    def test_global_overload_does_not_strike_user(self):
        g, _ = self.make(user_capacity=100, global_capacity=2, global_refill_per_sec=0.01)
        res = [g.check(i) for i in range(5)]
        self.assertEqual([r.reason for r in res[2:]], ["overloaded"] * 3)
        self.assertEqual(g.abuse.banned("4"), 0)

    async def test_run_charges_and_enforces_budget(self):
        g, _ = self.make(user_daily_tokens=1000)
        async def llm():
            return {"tokens": 400}
        for _ in range(2):
            await g.run(1, llm, est_tokens=400, usage=lambda r: r["tokens"])
        with self.assertRaises(BudgetExceeded):
            await g.run(1, llm, est_tokens=400)
        self.assertEqual(g.budget.used("1"), 800)

    def test_admin_ban_unban(self):
        g, _ = self.make()
        g.ban(5, 100)
        self.assertEqual(g.check(5).reason, "banned")
        g.unban(5)
        self.assertTrue(g.check(5))


class LogTests(unittest.TestCase):
    def test_redact(self):
        s = "GET https://api.telegram.org/bot123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw0/getMe"
        self.assertNotIn("AAHdqTcv", redact(s))
        self.assertNotIn("sk-ant-abcdefghijklmnop1234", redact("key=sk-ant-abcdefghijklmnop1234"))


class TelegramAdapterTests(unittest.IsolatedAsyncioTestCase):
    async def test_gate_blocks_with_handler_stop(self):
        tg = types.ModuleType("telegram"); ext = types.ModuleType("telegram.ext")
        class Update: ...
        class Stop(Exception): ...
        class TypeHandler:
            def __init__(self, t, cb): self.cb = cb
        tg.Update, ext.ApplicationHandlerStop, ext.TypeHandler = Update, Stop, TypeHandler
        sys.modules["telegram"], sys.modules["telegram.ext"] = tg, ext
        try:
            from asir.telegram import install
            c = Clock()
            g = Asir(cfg(user_capacity=1, user_refill_per_sec=0.01, out_global_capacity=100,
                          out_global_refill_per_sec=100), clock=c, mono=c)
            holder = {}
            class App:
                def add_handler(self, h, group=0): holder["h"], holder["g"] = h, group
            install(App(), g)
            self.assertEqual(holder["g"], -1)
            replies = []
            class Msg:
                text = "hi"
                async def reply_text(self, t): replies.append(t)
            class U:
                effective_user = types.SimpleNamespace(id=9)
                effective_message = Msg()
                effective_chat = types.SimpleNamespace(id=9)
            await holder["h"].cb(U(), None)           # first passes
            with self.assertRaises(Stop):
                await holder["h"].cb(U(), None)       # second blocked
            self.assertEqual(len(replies), 1)
        finally:
            sys.modules.pop("telegram", None); sys.modules.pop("telegram.ext", None)


class ASGITests(unittest.IsolatedAsyncioTestCase):
    async def test_429_with_retry_after(self):
        from asir.asgi import AsirASGI
        c = Clock()
        g = Asir(cfg(user_capacity=1, user_refill_per_sec=0.01, strike_threshold=50), clock=c, mono=c)
        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})
        mw = AsirASGI(app, g)
        out = []
        async def send(m): out.append(m)
        scope = {"type": "http", "client": ("1.2.3.4", 1), "headers": []}
        await mw(scope, None, send)
        await mw(scope, None, send)
        self.assertEqual([m["status"] for m in out if m["type"] == "http.response.start"], [200, 429])


if __name__ == "__main__":
    unittest.main()
