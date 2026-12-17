"""Everything a request handler needs, built once at startup."""

from __future__ import annotations

from dataclasses import dataclass

from . import dns as dns_mod
from . import hosts
from .auth import GitHub, TokenStore
from .config import Config
from .core import Mayfly
from .hub import Hub
from .images import Resolver
from .kube import Kube
from .pg import Pg
from .templates import Catalog


@dataclass
class Context:
    cfg: Config
    kube: Kube
    core: Mayfly
    tokens: TokenStore
    github: GitHub
    hub: Hub
    catalog: Catalog

    @classmethod
    def build(cls, cfg: Config, kube: Kube | None = None, dns: dns_mod.Provider | None = None) -> "Context":
        kube = kube or Kube()
        catalog = Catalog(cfg.templates_dir)
        strategy = hosts.strategy(cfg.hosts)
        dns = dns or dns_mod.provider(cfg.dns, strategy, cfg.secrets.cloudflare_dns_token)
        pg = None
        if cfg.database.host and cfg.secrets.postgres_password:
            pg = Pg(cfg.database, cfg.secrets.postgres_password)
        core = Mayfly(cfg, kube, dns, catalog, Resolver(), pg=pg)
        return cls(
            cfg=cfg,
            kube=kube,
            core=core,
            tokens=TokenStore(cfg, kube),
            github=GitHub(cfg),
            hub=Hub(kube),
            catalog=catalog,
        )
