# 🛡️ Threat model

Asir assumes public bots and LLM endpoints are attacked from three
directions at once:

1. **Floods and spam** — scripts burning CPU, money, or platform standing.
   Answered by rate limiting, escalating bans, reputation and robot-timing
   detection.
2. **Token/cost abuse** — draining paid API budgets. Answered by daily
   token budgets, response caching, concurrency caps and circuit breakers.
3. **Jailbreaks and prompt injection** — direct, obfuscated, hidden-content
   and indirect (document-borne) attacks. Answered by the Shield scanner,
   per-user suspicion memory, canary leak detection and untrusted-content
   fencing.

Everything runs in-process and offline; a blocked message never reaches
handlers, databases, or paid APIs.
