"""Credential encryption (Fernet) and sensitive-field log redaction helpers."""

import base64
import hashlib
import json
import os
import re
from typing import Any, Dict, Optional

_SENSITIVE_KEY_PARTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "authorization",
    "credential",
    "cookie",
    "session",
)

_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]+", re.IGNORECASE)
_KV_SECRET_RE = re.compile(
    r"((?:password|secret|token|api[_-]?key|access[_-]?key)\s*[:=]\s*['\"]?)([^'\",\s;]+)",
    re.IGNORECASE,
)


def _get_fernet():
    from cryptography.fernet import Fernet  # installed via python-jose[cryptography]

    explicit = (os.getenv("CREDENTIALS_ENCRYPTION_KEY") or "").strip()
    if explicit:
        try:
            return Fernet(explicit.encode("utf-8"))
        except Exception:
            # Allow arbitrary passphrase by deriving a valid 32-byte urlsafe Fernet key
            digest = hashlib.sha256(explicit.encode("utf-8")).digest()
            return Fernet(base64.urlsafe_b64encode(digest))

    seed = (os.getenv("JWT_SECRET_KEY") or "").strip() or "cloudguard-dev-secret-change-in-production"
    digest = hashlib.sha256(f"cloudguard-creds:{seed}".encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_credentials(creds: Dict[str, Any]) -> str:
    """Encrypt a credentials dict into a Fernet token string."""
    f = _get_fernet()
    raw = json.dumps(creds).encode("utf-8")
    return f.encrypt(raw).decode("utf-8")


def decrypt_credentials(token: Optional[str]) -> Dict[str, Any]:
    """Decrypt a stored Fernet token string back into a dict (empty dict on missing/failure)."""
    if not token:
        return {}
    try:
        f = _get_fernet()
        raw = f.decrypt(token.encode("utf-8"))
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def redact_text(text: Any) -> str:
    if text is None:
        return ""
    s = str(text)
    s = _BEARER_RE.sub(r"\1[REDACTED]", s)
    s = _KV_SECRET_RE.sub(r"\1[REDACTED]", s)
    return s


def redact_dict(data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not data or not isinstance(data, dict):
        return {}
    cleaned: Dict[str, Any] = {}
    for k, v in data.items():
        key_l = str(k).lower()
        if any(part in key_l for part in _SENSITIVE_KEY_PARTS):
            cleaned[k] = "[REDACTED]"
        elif isinstance(v, dict):
            cleaned[k] = redact_dict(v)
        elif isinstance(v, list):
            cleaned[k] = [redact_dict(i) if isinstance(i, dict) else redact_text(i) for i in v]
        elif isinstance(v, str):
            cleaned[k] = redact_text(v)
        else:
            cleaned[k] = v
    return cleaned
