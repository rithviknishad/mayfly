"""Runtime configuration.

Non-secret settings come from a YAML file (MAYFLY_CONFIG, mounted from the
`mayfly-config` ConfigMap). Secrets come only from environment variables,
which the Deployment fills from the `mayfly-secret` Secret. Nothing secret is
ever read from the config file, so the ConfigMap can live in git.
"""

from __future__ import annotations

import os
from datetime import timedelta
from functools import cached_property
from pathlib import Path

import yaml
from pydantic import BaseModel, Field, field_validator

from . import durations

REPO_TEMPLATES = Path(__file__).resolve().parents[2] / "templates"


class HostsConfig(BaseModel):
    # flat:   mf-care-login-k3x9.rithviknishad.dev
    # nested: login-k3x9.care.mf.rithviknishad.dev (needs a cert that covers it)
    strategy: str = "flat"
    zone: str = "rithviknishad.dev"
    prefix: str = "mf-"
    # Only for strategy: nested.
    nested_label: str = "mf"
    scheme: str = "https"


class DnsConfig(BaseModel):
    # cloudflare: one proxied CNAME per host, created and deleted by Mayfly.
    # none: something else (a wildcard record) already resolves every host.
    provider: str = "none"
    zone_id: str | None = None
    target: str | None = None  # e.g. <tunnel-id>.cfargotunnel.com
    proxied: bool = True
    comment_prefix: str = "mayfly:"
    api_base: str = "https://api.cloudflare.com/client/v4"


class DatabaseConfig(BaseModel):
    """The shared Postgres (k8s/mayfly/postgres.yaml in systems.nix).

    Unset host = templates that declare a database can't be used.
    """

    host: str | None = None
    port: int = 5432
    admin_user: str = "postgres"
    namespace: str = "mayfly"  # where the server runs (for the NetworkPolicy)
    pod_labels: dict[str, str] = Field(default_factory=lambda: {"app": "mayfly-postgres"})
    keep_goldens: int = 3  # newest per template, always kept
    golden_max_age_hours: int = 168  # others go once unused this long
    # Mayfly's own database on the same server, holding the audit log. Not a
    # name the sweep or `_droppable` ever matches, and never pruned.
    audit_db: str = "mayfly"


class WarmTarget(BaseModel):
    template: str = "care"
    profile: str | None = None


class LimitsConfig(BaseModel):
    default_ttl: str = "2h"
    max_ttl: str = "24h"  # per request and per extension
    max_lifetime: str = "72h"  # from creation, including extensions
    max_instances: int = 3
    max_per_owner: int = 2
    step_timeout: str = "20m"

    @field_validator("default_ttl", "max_ttl", "max_lifetime", "step_timeout")
    @classmethod
    def _dur(cls, v: str) -> str:
        durations.parse(v)
        return v

    def td(self, name: str) -> timedelta:
        return durations.parse(getattr(self, name))


class QuotaConfig(BaseModel):
    # Per instance namespace. A CARE instance needs ~2Gi; these leave room
    # for a seed Job running next to the app.
    requests_cpu: str = "2"
    requests_memory: str = "3Gi"
    limits_memory: str = "5Gi"
    pods: int = 20
    # LimitRange defaults for containers that declare nothing.
    default_request_cpu: str = "50m"
    default_request_memory: str = "64Mi"
    default_limit_memory: str = "1Gi"


class AuthConfig(BaseModel):
    # GitHub logins allowed into the portal. Not secret, so it lives here.
    github_allowlist: list[str] = Field(default_factory=list)
    session_max_age: int = 12 * 3600


class SchedulingConfig(BaseModel):
    priority_class: str | None = "mayfly-low"
    node_selector: dict[str, str] = Field(default_factory=dict)
    tolerations: list[dict] = Field(default_factory=list)
    # Ingress controller namespace, allowed through the instance NetworkPolicy.
    ingress_namespace: str = "kube-system"
    # Never reachable from instance pods (pod + service CIDRs, LAN, tailnet).
    blocked_egress_cidrs: list[str] = Field(
        default_factory=lambda: [
            "10.42.0.0/16",
            "10.43.0.0/16",
            "192.168.0.0/16",
            "172.16.0.0/12",
            "100.64.0.0/10",
            "169.254.0.0/16",
        ]
    )


class Config(BaseModel):
    namespace: str = "mayfly"  # where Mayfly itself and its tokens live
    public_url: str = "https://mayfly.rithviknishad.dev"
    templates_dir: str = str(REPO_TEMPLATES)
    kustomize: str = "kustomize"
    hosts: HostsConfig = Field(default_factory=HostsConfig)
    dns: DnsConfig = Field(default_factory=DnsConfig)
    limits: LimitsConfig = Field(default_factory=LimitsConfig)
    quota: QuotaConfig = Field(default_factory=QuotaConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    scheduling: SchedulingConfig = Field(default_factory=SchedulingConfig)
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    # What `mayfly-warm` keeps a golden database ready for.
    warm: list[WarmTarget] = Field(default_factory=list)
    # Repositories a template or a caller may use, checked on every container
    # after rendering. "x/" allows everything under x; otherwise exact repo.
    image_allowlist: list[str] = Field(
        default_factory=lambda: [
            "ghcr.io/ohcnetwork/",
            "ghcr.io/10bedicu/",
            "ghcr.io/rithviknishad/",
            "docker.io/library/postgres",
            "docker.io/library/redis",
            "docker.io/library/busybox",
            "docker.io/traefik/whoami",
            "docker.io/versity/versitygw",
        ]
    )
    reconcile_interval: float = 5.0
    # Development only: skip GitHub and sign in as this login. Refused unless
    # MAYFLY_ENV=dev, so a stray env var can't open the portal in production.
    dev_login: str | None = None

    @cached_property
    def secrets(self) -> "Secrets":
        return Secrets.from_env()

    @classmethod
    def load(cls, path: str | os.PathLike | None = None) -> "Config":
        path = path or os.environ.get("MAYFLY_CONFIG")
        data: dict = {}
        if path and Path(path).exists():
            data = yaml.safe_load(Path(path).read_text()) or {}
        cfg = cls.model_validate(data)
        if os.environ.get("MAYFLY_TEMPLATES_DIR"):
            cfg.templates_dir = os.environ["MAYFLY_TEMPLATES_DIR"]
        if os.environ.get("MAYFLY_PUBLIC_URL"):
            cfg.public_url = os.environ["MAYFLY_PUBLIC_URL"].rstrip("/")
        # Not secret, but it travels with the token in the sops file so the
        # two are set up together.
        zone = (os.environ.get("CLOUDFLARE_ZONE_ID") or "").strip()
        if not cfg.dns.zone_id and zone and not zone.startswith("<"):
            cfg.dns.zone_id = zone
        dev = os.environ.get("MAYFLY_DEV_LOGIN")
        if dev and os.environ.get("MAYFLY_ENV") == "dev":
            cfg.dev_login = dev
        return cfg


class Secrets(BaseModel):
    bootstrap_token: str | None = None
    cloudflare_dns_token: str | None = None
    session_key: str | None = None
    github_client_id: str | None = None
    github_client_secret: str | None = None
    postgres_password: str | None = None

    @classmethod
    def from_env(cls) -> "Secrets":
        def g(k: str) -> str | None:
            v = (os.environ.get(k) or "").strip()
            # "<cloudflare api token>" etc. are secret.example.yaml
            # placeholders that haven't been filled in yet: treat as unset.
            return None if not v or (v.startswith("<") and v.endswith(">")) else v

        return cls(
            bootstrap_token=g("MAYFLY_BOOTSTRAP_TOKEN"),
            cloudflare_dns_token=g("CLOUDFLARE_DNS_TOKEN"),
            session_key=g("MAYFLY_SESSION_KEY"),
            github_client_id=g("GITHUB_CLIENT_ID"),
            github_client_secret=g("GITHUB_CLIENT_SECRET"),
            postgres_password=g("MAYFLY_PG_PASSWORD"),
        )

    def __repr__(self) -> str:  # never let a secret reach a log line
        set_ = [k for k, v in self.model_dump().items() if v]
        return f"Secrets(set={set_})"

    __str__ = __repr__
