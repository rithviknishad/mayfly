"""Instance ids and host names.

The id doubles as the namespace name, so it follows DNS-1123 label rules:
lowercase alphanumerics and dashes, at most 63 characters. Host naming is a
strategy so the scheme can change later (decision 1 in the plan). Existing
instances keep the hosts recorded on their namespace; a new strategy only
applies to instances created after the switch.
"""

from __future__ import annotations

import re
import secrets
import string

from .config import HostsConfig
from .errors import InvalidSpec

# Leaves room for "--<host name>" on extra hosts in the flat strategy.
MAX_ID = 50
_ALPHABET = string.ascii_lowercase + string.digits
_SLUG_RE = re.compile(r"[^a-z0-9]+")
_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def slugify(text: str) -> str:
    return _SLUG_RE.sub("-", text.lower()).strip("-")


def random_suffix(n: int = 4) -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(n))


def make_id(cfg: HostsConfig, template: str, name: str, suffix: str | None = None) -> str:
    slug = slugify(name)
    if not slug:
        raise InvalidSpec(
            "The instance name needs at least one letter or digit.",
            hint="Use something short like 'login-flow'.",
        )
    suffix = suffix or random_suffix()
    head = f"{cfg.prefix}{slugify(template)}-"
    room = MAX_ID - len(head) - len(suffix) - 1
    slug = slug[:room].strip("-")
    ident = f"{head}{slug}-{suffix}"
    if not _LABEL_RE.match(ident):
        raise InvalidSpec(f"Can't make a valid id from {name!r}.")
    return ident


class Strategy:
    def __init__(self, cfg: HostsConfig):
        self.cfg = cfg

    def hosts(self, ident: str, names: list[str]) -> dict[str, str]:
        raise NotImplementedError

    def owns(self, fqdn: str) -> bool:
        """True only for names this strategy could have produced.

        The DNS fence relies on this: Mayfly never creates or deletes a record
        that fails this check, whatever the caller asked for.
        """
        raise NotImplementedError


class Flat(Strategy):
    """mf-care-login-k3x9.zone, extra hosts mf-care-login-k3x9--api.zone"""

    def hosts(self, ident, names):
        out = {}
        for i, n in enumerate(names):
            label = ident if i == 0 else f"{ident}--{slugify(n)}"
            if len(label) > 63:
                raise InvalidSpec(f"Host label too long: {label}")
            out[n] = f"{label}.{self.cfg.zone}"
        return out

    def owns(self, fqdn):
        zone = re.escape(self.cfg.zone)
        prefix = re.escape(self.cfg.prefix)
        return bool(re.fullmatch(rf"{prefix}[a-z0-9-]{{1,60}}\.{zone}", fqdn))


class Nested(Strategy):
    """login-k3x9.care.mf.zone, extra hosts api--login-k3x9.care.mf.zone

    Needs an edge certificate for *.<template>.mf.<zone> (Cloudflare Advanced
    Certificate Manager) or a dedicated zone.
    """

    def hosts(self, ident, names):
        rest = ident.removeprefix(self.cfg.prefix)
        template, _, tail = rest.partition("-")
        base = f"{template}.{self.cfg.nested_label}.{self.cfg.zone}"
        out = {}
        for i, n in enumerate(names):
            label = tail if i == 0 else f"{slugify(n)}--{tail}"
            out[n] = f"{label}.{base}"
        return out

    def owns(self, fqdn):
        zone = re.escape(self.cfg.zone)
        lab = re.escape(self.cfg.nested_label)
        return bool(re.fullmatch(rf"[a-z0-9-]{{1,63}}\.[a-z0-9-]{{1,63}}\.{lab}\.{zone}", fqdn))


STRATEGIES = {"flat": Flat, "nested": Nested}


def strategy(cfg: HostsConfig) -> Strategy:
    try:
        return STRATEGIES[cfg.strategy](cfg)
    except KeyError:
        raise ValueError(f"unknown host strategy {cfg.strategy!r}; use one of {sorted(STRATEGIES)}")
