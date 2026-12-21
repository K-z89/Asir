"""Offline demo (no network, no token needed): see Asir absorb an attack.

    python examples/simulate_attack.py
"""
import asyncio
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from asir import BudgetExceeded, CircuitOpen, Config, Asir  # noqa: E402


async def main():
    guard = Asir(Config(db_path=None, user_daily_tokens=1000, strike_threshold=5,
                         breaker_failures=3, max_retries=0))

    print("== 1) one user floods the bot with 40 messages ==")
    results = [guard.check(666, text=f"spam {i}") for i in range(40)]
    summary = {}
    for r in results:
        summary[r.reason] = summary.get(r.reason, 0) + 1
    print("   verdicts:", summary)
    print("   replies we are allowed to send:", sum(r.notify for r in results), "of 40")
    print("   a normal user at the same time:", "allowed" if guard.check(1, "hello") else "BLOCKED")

    print("\n== 2) token budget: user asks the LLM 3 times (est. 400 tokens each, limit 1000) ==")
    async def fake_llm(prompt):
        return {"text": "...", "tokens_used": 400}
    for i in range(3):
        try:
            await guard.run(7, fake_llm, "hi", est_tokens=400, usage=lambda r: r["tokens_used"])
            print(f"   call {i + 1}: ok (used {guard.budget.used('7')})")
        except BudgetExceeded as e:
            print(f"   call {i + 1}: refused -> {e.reason}  (no paid request was made)")

    print("\n== 3) upstream answers 429 'retry after 0.3s' ==")
    class RetryAfter(Exception):
        retry_after = 0.3
    attempts = []
    async def api():
        attempts.append(time.monotonic())
        if len(attempts) == 1:
            raise RetryAfter()
        return "ok"
    t0 = time.monotonic()
    print("   result:", await guard.upstream.call(api, retries=2), f"after {time.monotonic() - t0:.2f}s, {len(attempts)} attempts")

    print("\n== 4) upstream goes down ==")
    calls = []
    async def down():
        calls.append(1)
        raise ConnectionError("upstream down")
    for _ in range(6):
        try:
            await guard.upstream.call(down)
        except CircuitOpen as e:
            print(f"   circuit OPEN: request rejected locally (retry in {e.retry_after:.0f}s)")
            break
        except ConnectionError:
            pass
    print(f"   real upstream calls made: {len(calls)} (instead of hammering it forever)")
    print("\n== 5) spam + zero-width trick + cache + human challenge ==")
    g2 = Asir(Config(db_path=None, user_capacity=100, dup_limit=1, robotic_check=False))
    print("   spam links  :", g2.check(1, "http://a.io http://b.io http://c.io http://d.io").reason)
    g2.check(2, "buy now")
    print("   zero-width  :", g2.check(2, "buy\u200b now").reason, "(invisible chars can't bypass duplicate detection)")
    async def llm():
        return "paid answer"
    for _ in range(3):
        await g2.run(3, llm, est_tokens=300, cache_key="same prompt")
    print("   3 identical prompts -> tokens charged:", g2.budget.used("3"), "(cache served the rest)")
    g2.reputation.bad("9", 40)
    v = g2.check(9, "hello")
    print("   low-reputation user gets:", v.reason, "->", v.challenge)

    print("\nstats:", guard.stats())


asyncio.run(main())
