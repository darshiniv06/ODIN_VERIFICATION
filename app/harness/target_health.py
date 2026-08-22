import time
import logging
from typing import Tuple, Optional

import requests

from app.harness.scope_policy import ScopePolicy

logger = logging.getLogger("app.harness.target_health")


class TargetHealthChecker:
    """
    Cheap liveness probe run before any finding is dispatched to a verifier
    (SqliVerifier/XssVerifier/CsrfVerifier all assume the target is up --
    without this, a dead container just burns the full tool timeout per finding).

    HEAD first (cheapest); falls back to GET since some targets, including
    Juice Shop's SPA routes, don't implement HEAD cleanly. Every probe is
    scope-checked via ScopePolicy first so this can never be used to reach
    outside the authorized testing surface.
    """

    PROBE_TIMEOUT = 5
    CACHE_TTL = 15  # seconds; avoids re-probing the same target for every finding in a batch

    _cache: dict = {}  # target_url -> (checked_at, healthy, reason)

    @classmethod
    def check(cls, target_url: str, use_cache: bool = True) -> Tuple[bool, str]:
        if not target_url:
            return False, "Empty target URL."

        if not ScopePolicy.validate_target(target_url):
            return False, "Target is outside the authorized scope; refusing to probe."

        if use_cache:
            cached = cls._cache.get(target_url)
            if cached and (time.time() - cached[0]) < cls.CACHE_TTL:
                return cached[1], cached[2]

        healthy, reason = cls._probe(target_url)
        cls._cache[target_url] = (time.time(), healthy, reason)
        return healthy, reason

    @classmethod
    def _probe(cls, target_url: str) -> Tuple[bool, str]:
        headers = {"User-Agent": "AI-Vuln-Verifier-HealthCheck/1.0"}

        try:
            resp = requests.head(target_url, timeout=cls.PROBE_TIMEOUT, headers=headers, allow_redirects=True)
            if resp.status_code < 500:
                return True, f"HEAD {resp.status_code}"
        except requests.exceptions.RequestException as e:
            logger.debug(f"HEAD probe failed for {target_url}: {e}")

        try:
            resp = requests.get(target_url, timeout=cls.PROBE_TIMEOUT, headers=headers, allow_redirects=True)
            if resp.status_code < 500:
                return True, f"GET {resp.status_code}"
            return False, f"Target responded with server error: GET {resp.status_code}"
        except requests.exceptions.RequestException as e:
            return False, f"Target unreachable: {e}"

    @classmethod
    def clear_cache(cls, target_url: Optional[str] = None):
        """Called by ContainerRecoveryManager after a restart so the next check re-probes live."""
        if target_url:
            cls._cache.pop(target_url, None)
        else:
            cls._cache.clear()