"""DNS providers.

A Cloudflare API token can't be limited to some records of a zone, so the
fence lives here: Mayfly only creates or deletes a record when the host
strategy says it could have produced the name AND (for deletes and reuse) the
record carries Mayfly's `mayfly:<namespace>` comment. Deletes re-read the
record first, so a stale record id can never point Mayfly at a real host.
"""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from .config import DnsConfig
from .errors import Conflict, Unavailable
from .hosts import Strategy


@dataclass
class Record:
    id: str
    name: str
    comment: str


class FenceError(RuntimeError):
    """Mayfly refused to touch a record. Always a bug or a tampered input."""


class Provider:
    def __init__(self, cfg: DnsConfig, strategy: Strategy):
        self.cfg = cfg
        self.strategy = strategy

    def comment(self, ns: str) -> str:
        return f"{self.cfg.comment_prefix}{ns}"

    def check(self, fqdn: str) -> None:
        if not self.strategy.owns(fqdn):
            raise FenceError(f"refusing to manage DNS for {fqdn}: not a name Mayfly creates")

    async def ensure(self, fqdn: str, ns: str) -> str | None:
        raise NotImplementedError

    async def delete(self, record_id: str | None, fqdn: str, ns: str) -> None:
        raise NotImplementedError

    async def owned(self) -> list[Record]:
        raise NotImplementedError

    async def aclose(self) -> None:
        pass


class NoDns(Provider):
    """Something else (e.g. a wildcard record) already resolves every host."""

    async def ensure(self, fqdn, ns):
        self.check(fqdn)
        return None

    async def delete(self, record_id, fqdn, ns):
        self.check(fqdn)

    async def owned(self):
        return []


class Cloudflare(Provider):
    def __init__(self, cfg: DnsConfig, strategy: Strategy, token: str, client: httpx.AsyncClient | None = None):
        super().__init__(cfg, strategy)
        if not (cfg.zone_id and cfg.target and token):
            raise ValueError("cloudflare DNS needs dns.zone_id, dns.target and CLOUDFLARE_DNS_TOKEN")
        self.client = client or httpx.AsyncClient(
            base_url=f"{cfg.api_base}/zones/{cfg.zone_id}",
            headers={"Authorization": f"Bearer {token}"},
            timeout=20,
        )

    async def _call(self, method: str, url: str, **kw) -> dict:
        try:
            r = await self.client.request(method, url, **kw)
        except httpx.HTTPError as e:
            raise Unavailable(f"Couldn't reach Cloudflare: {e}.")
        try:
            body = r.json()
        except ValueError:
            body = {}
        if r.status_code == 404 and method in ("GET", "DELETE"):
            return {"result": None}
        if r.status_code >= 400 or not body.get("success", False):
            msgs = "; ".join(e.get("message", "") for e in body.get("errors", [])) or r.text[:200]
            raise Unavailable(f"Cloudflare refused {method} {url}: {msgs}")
        return body

    async def _find(self, fqdn: str) -> list[dict]:
        body = await self._call("GET", "/dns_records", params={"name": fqdn, "per_page": 100})
        return [r for r in body.get("result") or [] if r.get("name") == fqdn]

    async def ensure(self, fqdn: str, ns: str) -> str:
        self.check(fqdn)
        mine = self.comment(ns)
        for rec in await self._find(fqdn):
            if rec.get("comment") == mine:
                return rec["id"]  # a retry of the same create
            raise Conflict(f"{fqdn} already has a DNS record that Mayfly didn't create.")
        body = await self._call(
            "POST",
            "/dns_records",
            json={
                "type": "CNAME",
                "name": fqdn,
                "content": self.cfg.target,
                "proxied": self.cfg.proxied,
                "ttl": 1,
                "comment": mine,
            },
        )
        return body["result"]["id"]

    async def delete(self, record_id: str | None, fqdn: str, ns: str) -> None:
        self.check(fqdn)
        mine = self.comment(ns)
        candidates = []
        if record_id:
            body = await self._call("GET", f"/dns_records/{record_id}")
            if body.get("result"):
                candidates.append(body["result"])
        if not candidates:
            candidates = await self._find(fqdn)
        for rec in candidates:
            if rec.get("name") != fqdn or rec.get("comment") != mine:
                raise FenceError(f"refusing to delete record {rec.get('id')} for {rec.get('name')}: not ours")
            self.check(rec["name"])
            await self._call("DELETE", f"/dns_records/{rec['id']}")

    async def owned(self) -> list[Record]:
        out: list[Record] = []
        page = 1
        while True:
            body = await self._call(
                "GET",
                "/dns_records",
                params={"comment.startswith": self.cfg.comment_prefix, "per_page": 100, "page": page},
            )
            for rec in body.get("result") or []:
                comment = rec.get("comment") or ""
                # Filter again here: never trust a server-side filter with deletes.
                if comment.startswith(self.cfg.comment_prefix) and self.strategy.owns(rec.get("name", "")):
                    out.append(Record(rec["id"], rec["name"], comment))
            info = body.get("result_info") or {}
            if page >= int(info.get("total_pages") or 1):
                return out
            page += 1

    async def aclose(self) -> None:
        await self.client.aclose()


class Unconfigured(Provider):
    """Cloudflare is selected but the token or zone ID is missing.

    The server still starts (portal, health, listing all work); creating an
    instance fails with a message that says what to set.
    """

    MESSAGE = "DNS isn't configured yet, so instances can't get a public name."
    HINT = "Set CLOUDFLARE_DNS_TOKEN and CLOUDFLARE_ZONE_ID (systems.nix: just mayfly-secrets, then just mayfly-deploy)."

    async def ensure(self, fqdn, ns):
        raise Unavailable(self.MESSAGE, hint=self.HINT)

    async def delete(self, record_id, fqdn, ns):
        self.check(fqdn)
        if record_id:  # a record from when DNS was configured: don't pretend
            raise Unavailable(self.MESSAGE, hint=self.HINT)

    async def owned(self):
        return []


def provider(cfg: DnsConfig, strategy: Strategy, token: str | None) -> Provider:
    if cfg.provider == "cloudflare":
        if not (token and cfg.zone_id and cfg.target):
            return Unconfigured(cfg, strategy)
        return Cloudflare(cfg, strategy, token)
    if cfg.provider == "none":
        return NoDns(cfg, strategy)
    raise ValueError(f"unknown DNS provider {cfg.provider!r}")
