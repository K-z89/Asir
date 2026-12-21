# Security policy

## Reporting a vulnerability or a bypass
Please open a **private** security advisory on GitHub (Security → Report a vulnerability) instead of a public issue.
Include the input that bypasses a layer, the `Config` you used, and the version (`asir.__version__`).

Detection bypasses of the jailbreak shield are expected to exist: it is a heuristic layer. We still want to hear about
them, because each one becomes a regression test (`tests/test_shield.py`) and a better rule.

## What is in scope
- Bypasses of rate limits, bans, budgets, challenge or the shield that a normal user could trigger by accident or on purpose.
- Crashes, hangs or unbounded memory/CPU growth caused by crafted input (ReDoS, huge payloads, key flooding).
- Secrets leaking into logs or metrics.

## Out of scope
- Volumetric network DDoS (use Cloudflare or a firewall).
- Model-side safety: Asir sits *in front of* and *around* your model; it does not replace the model's own safeguards.
