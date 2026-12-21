"""Asir (اسیر) - shield for bots and APIs: rate limits, token budgets, bans, safe upstream calls."""
from .abuse import AbuseDetector
from .breaker import CircuitBreaker
from .budget import Budget, BudgetExceeded, estimate_tokens
from .config import Config
from .algorithms import GCRALimiter, LeakyBucket, SlidingWindowLimiter, make_limiter
from .anomaly import RoboticDetector
from .attack import AttackMode
from .cache import TTLCache
from .challenge import ChallengeManager
from .guard import Asir, BusyError, Verdict
from .keypool import KeyPool, NoKeyAvailable
from .reputation import Reputation
from .shield import OutputReport, Shield, ShieldReport, strip_hidden
from .spam import analyze, sanitize
from .limiter import RateLimiter
from .logs import install_redaction, redact
from .storage import Storage
from .upstream import CircuitOpen, UpstreamGuard, classify

__version__ = "1.1.0"
__all__ = [
    "BusyError", "GCRALimiter", "LeakyBucket", "SlidingWindowLimiter", "make_limiter",
    "RoboticDetector", "AttackMode", "TTLCache", "ChallengeManager", "KeyPool",
    "NoKeyAvailable", "Reputation", "analyze", "sanitize",
    "Shield", "ShieldReport", "OutputReport", "strip_hidden",
    "Asir", "Verdict", "Config", "Storage", "RateLimiter", "CircuitBreaker",
    "AbuseDetector", "Budget", "BudgetExceeded", "estimate_tokens",
    "UpstreamGuard", "CircuitOpen", "classify", "install_redaction", "redact",
]
