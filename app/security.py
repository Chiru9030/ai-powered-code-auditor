from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections import defaultdict
from threading import Lock
from typing import Any


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(val: str) -> bytes:
    pad = "=" * ((4 - (len(val) % 4)) % 4)
    return base64.urlsafe_b64decode(val + pad)


class TokenAuthManager:
    """Handles scrypt key derivation, constant-time API key verification, and HS256 JWT tokens."""

    def __init__(self, api_key: str, session_secret: str) -> None:
        self._salt = secrets.token_bytes(16)
        self._api_key = api_key
        self._api_scrypt = hashlib.scrypt(api_key.encode("utf-8"), salt=self._salt, n=16384, r=8, p=1, dklen=32)
        self._secret = session_secret.encode("utf-8")

    def verify_api_key(self, candidate: str) -> bool:
        if not candidate:
            return False
        cand_scrypt = hashlib.scrypt(candidate.encode("utf-8"), salt=self._salt, n=16384, r=8, p=1, dklen=32)
        return hmac.compare_digest(cand_scrypt, self._api_scrypt) and hmac.compare_digest(candidate, self._api_key)

    def issue_jwt(self, sub: str = "devsecops-lead", role: str = "admin", ttl_seconds: int = 28800) -> str:
        header = _b64u_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
        claims = {
            "sub": sub,
            "role": role,
            "exp": int(time.time()) + ttl_seconds,
        }
        payload = _b64u_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header}.{payload}".encode("ascii")
        sig = _b64u_encode(hmac.new(self._secret, signing_input, hashlib.sha256).digest())
        return f"{header}.{payload}.{sig}"

    def verify_jwt(self, token: str) -> dict[str, Any] | None:
        parts = token.strip().split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, sig_b64 = parts
        expected = _b64u_encode(hmac.new(self._secret, f"{header_b64}.{payload_b64}".encode("ascii"), hashlib.sha256).digest())
        if not hmac.compare_digest(sig_b64, expected):
            return None
        try:
            claims = json.loads(_b64u_decode(payload_b64).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        if not isinstance(claims.get("exp"), (int, float)) or time.time() > float(claims["exp"]):
            return None
        return claims


def verify_github_signature(raw_body: bytes, header_sig: str, webhook_secret: str) -> bool:
    if not webhook_secret:
        return True
    if not header_sig or not header_sig.startswith("sha256="):
        return False
    digest = "sha256=" + hmac.new(webhook_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(digest, header_sig.strip())


class SlidingRateLimiter:
    """Thread-safe per-IP sliding-window request throttle."""

    def __init__(self, max_requests: int = 120, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._lock = Lock()
        self._buckets: dict[str, list[float]] = defaultdict(list)

    def allow(self, client_ip: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            hits = [ts for ts in self._buckets[client_ip] if ts > cutoff]
            if len(hits) >= self.max_requests:
                self._buckets[client_ip] = hits
                return False
            hits.append(now)
            self._buckets[client_ip] = hits
            return True
