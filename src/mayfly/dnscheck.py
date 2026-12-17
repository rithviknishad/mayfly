"""Has a new DNS record reached the zone's own nameservers yet?

An instance isn't reported ready until it has. Otherwise an agent can look
its name up in the few seconds before Cloudflare serves the brand-new
record, get NXDOMAIN, and have a resolver on the way cache that answer for
up to the zone's negative TTL (30 minutes on Cloudflare). On avocado that
resolver is MagicDNS's upstream, so the agent then can't reach its own
instance. Asking the authoritative servers directly never caches anything
on the way.
"""

from __future__ import annotations

import logging

import dns.asyncquery
import dns.asyncresolver
import dns.message
import dns.rcode
import dns.rdatatype

log = logging.getLogger("mayfly.dns")


class Propagation:
    def __init__(self, zone: str):
        self.zone = zone
        self._servers: list[str] | None = None

    async def _nameservers(self) -> list[str]:
        if self._servers is None:
            resolver = dns.asyncresolver.Resolver()
            names = [r.target.to_text() for r in await resolver.resolve(self.zone, "NS")]
            ips: list[str] = []
            for n in names:
                try:
                    ips += [r.to_text() for r in await resolver.resolve(n, "A")]
                except Exception as e:  # one unresolvable NS is fine
                    log.info("NS %s: %s", n, e)
            self._servers = ips
        return self._servers

    async def served(self, fqdn: str) -> bool:
        """True once an authoritative server answers `fqdn` with records."""
        try:
            servers = await self._nameservers()
        except Exception as e:
            log.warning("can't find nameservers for %s: %s", self.zone, e)
            return True  # don't hold instances hostage to this check
        query = dns.message.make_query(fqdn, dns.rdatatype.A)
        for ip in servers[:2]:
            try:
                resp = await dns.asyncquery.udp(query, ip, timeout=3)
            except Exception:
                continue
            if resp.rcode() == dns.rcode.NOERROR and resp.answer:
                return True
            return False
        return False
