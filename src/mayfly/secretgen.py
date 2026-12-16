"""Per-instance Secrets, generated in-cluster and never returned or logged."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets

from cryptography.hazmat.primitives.asymmetric import rsa

from .templates import SecretSpec


def _b64url_uint(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def rsa_jwks_b64() -> str:
    """A base64 JWK set with one RS256 private key.

    Same shape CARE's own generate_encoded_jwks() produces, so the backend
    reads it from JWKS_BASE64 exactly as it would its own.
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_numbers()
    pub = priv.public_numbers
    jwk = {
        "kty": "RSA",
        "alg": "RS256",
        "n": _b64url_uint(pub.n),
        "e": _b64url_uint(pub.e),
        "d": _b64url_uint(priv.d),
        "p": _b64url_uint(priv.p),
        "q": _b64url_uint(priv.q),
        "dp": _b64url_uint(priv.dmp1),
        "dq": _b64url_uint(priv.dmq1),
        "qi": _b64url_uint(priv.iqmp),
    }
    thumb = json.dumps({k: jwk[k] for k in ("e", "kty", "n")}, separators=(",", ":"), sort_keys=True)
    jwk["kid"] = base64.urlsafe_b64encode(hashlib.sha256(thumb.encode()).digest()).rstrip(b"=").decode()
    return base64.b64encode(json.dumps({"keys": [jwk]}).encode()).decode()


def generate(spec: SecretSpec) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, g in spec.generate.items():
        if g.jwks == "rsa":
            out[key] = rsa_jwks_b64()
        elif g.random == "urlsafe":
            out[key] = secrets.token_urlsafe(g.length)
        else:
            out[key] = secrets.token_hex(g.length)
    for key, tmpl in spec.derive.items():
        out[key] = re.sub(r"\$\{(\w+)\}", lambda m: out[m.group(1)], tmpl)
    return out
