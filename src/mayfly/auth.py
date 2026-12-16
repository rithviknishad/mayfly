"""Who is calling.

Agents and scripts send a bearer token: either the bootstrap token from sops
or a personal token minted in the portal. Personal tokens are stored only as
SHA-256 hashes, one Secret each in Mayfly's own namespace, so revoking one
is deleting its Secret. People sign in to the portal with GitHub; only logins
on the allowlist get in, and the allowlist is re-checked on every request.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlencode

import httpx

from . import ANN, LABEL_MANAGED, LABEL_TOKEN
from .config import Config
from .errors import Forbidden, InvalidSpec, NotFound
from .kube import Kube
from .models import Actor

_TOKEN_RE = re.compile(r"^mft_([a-z0-9]{8})_([A-Za-z0-9_-]{20,})$")


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


@dataclass
class TokenInfo:
    id: str
    name: str
    created_by: str
    created_at: str


class TokenStore:
    CACHE_SECONDS = 30

    def __init__(self, cfg: Config, kube: Kube):
        self.cfg = cfg
        self.kube = kube
        self._cache: dict[str, tuple[float, tuple[str, str] | None]] = {}

    def _secret_name(self, tid: str) -> str:
        return f"mayfly-token-{tid}"

    async def verify(self, token: str | None) -> Actor | None:
        if not token:
            return None
        boot = self.cfg.secrets.bootstrap_token
        if boot and hmac.compare_digest(token.encode(), boot.encode()):
            return Actor(kind="token", name="bootstrap")
        m = _TOKEN_RE.match(token)
        if not m:
            return None
        tid = m.group(1)
        hit = self._cache.get(tid)
        if not hit or time.monotonic() - hit[0] > self.CACHE_SECONDS:
            sec = await self.kube.own_secret(self.cfg.namespace, self._secret_name(tid))
            entry = None
            if sec and (sec.metadata.labels or {}).get(LABEL_TOKEN) == "true" and sec.data:
                digest = base64.b64decode(sec.data.get("sha256", "")).decode()
                name = (sec.metadata.annotations or {}).get(f"{ANN}/token-name", tid)
                entry = (digest, name)
            hit = (time.monotonic(), entry)
            self._cache[tid] = hit
        entry = hit[1]
        if entry and hmac.compare_digest(_sha(token), entry[0]):
            return Actor(kind="token", name=entry[1])
        return None

    async def create(self, name: str, actor: Actor) -> tuple[str, TokenInfo]:
        name = name.strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._@/-]{0,59}", name):
            raise InvalidSpec("Token names use letters, digits, spaces and . _ @ / - (up to 60).")
        tid = secrets.token_hex(4)
        token = f"mft_{tid}_{secrets.token_urlsafe(32)}"
        created = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        await self.kube.create_secret(
            {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": self._secret_name(tid),
                    "namespace": self.cfg.namespace,
                    "labels": {LABEL_TOKEN: "true", LABEL_MANAGED: "false"},
                    "annotations": {
                        f"{ANN}/token-name": name,
                        f"{ANN}/created-by": actor.id,
                        f"{ANN}/created-at": created,
                    },
                },
                "type": "Opaque",
                "stringData": {"sha256": _sha(token)},
            }
        )
        return token, TokenInfo(tid, name, actor.id, created)

    async def list(self) -> list[TokenInfo]:
        out = []
        for s in await self.kube.own_secrets(self.cfg.namespace, {LABEL_TOKEN: "true"}):
            a = s.metadata.annotations or {}
            tid = s.metadata.name.removeprefix("mayfly-token-")
            out.append(TokenInfo(tid, a.get(f"{ANN}/token-name", tid), a.get(f"{ANN}/created-by", ""), a.get(f"{ANN}/created-at", "")))
        return sorted(out, key=lambda t: t.created_at, reverse=True)

    async def revoke(self, tid: str) -> None:
        if not re.fullmatch(r"[a-z0-9]{8}", tid):
            raise NotFound(f"No token {tid!r}.")
        await self.kube.delete_secret(self.cfg.namespace, self._secret_name(tid))
        self._cache.pop(tid, None)


def bearer(headers) -> str | None:
    h = headers.get("authorization") or ""
    if h.lower().startswith("bearer "):
        return h[7:].strip()
    return None


# --- GitHub sign-in ---------------------------------------------------------------


class GitHub:
    AUTHORIZE = "https://github.com/login/oauth/authorize"
    TOKEN = "https://github.com/login/oauth/access_token"
    USER = "https://api.github.com/user"

    def __init__(self, cfg: Config, client: httpx.AsyncClient | None = None):
        self.cfg = cfg
        self.client = client or httpx.AsyncClient(timeout=15)

    @property
    def configured(self) -> bool:
        s = self.cfg.secrets
        return bool(s.github_client_id and s.github_client_secret)

    @property
    def redirect_uri(self) -> str:
        return f"{self.cfg.public_url}/auth/github/callback"

    def authorize_url(self, state: str) -> str:
        q = urlencode(
            {
                "client_id": self.cfg.secrets.github_client_id,
                "redirect_uri": self.redirect_uri,
                "state": state,
                "allow_signup": "false",
            }
        )
        return f"{self.AUTHORIZE}?{q}"

    async def login_for(self, code: str) -> str:
        """Exchange the code, read the login, and forget the GitHub token."""
        r = await self.client.post(
            self.TOKEN,
            headers={"Accept": "application/json"},
            data={
                "client_id": self.cfg.secrets.github_client_id,
                "client_secret": self.cfg.secrets.github_client_secret,
                "code": code,
                "redirect_uri": self.redirect_uri,
            },
        )
        access = r.json().get("access_token") if r.status_code == 200 else None
        if not access:
            raise Forbidden("GitHub didn't accept the sign-in. Try again.")
        u = await self.client.get(self.USER, headers={"Authorization": f"Bearer {access}", "Accept": "application/vnd.github+json"})
        if u.status_code != 200:
            raise Forbidden("Couldn't read your GitHub profile. Try again.")
        return u.json()["login"]


def allowed_login(cfg: Config, login: str | None) -> bool:
    if not login:
        return False
    return login.lower() in {x.lower() for x in cfg.auth.github_allowlist}
