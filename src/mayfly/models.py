"""Request and response shapes shared by MCP, REST and the portal."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

State = Literal["provisioning", "seeding", "ready", "failed", "expired", "destroying"]


class Actor(BaseModel):
    """Who made a request: a GitHub user in the portal, a named token, or
    Mayfly itself (the reaper)."""

    kind: Literal["github", "token", "mayfly"]
    name: str
    # Where the request came in: portal, mcp, api, cli, reaper or warm. Only
    # the audit log reads it.
    via: str | None = None
    # Personal tokens: the token's id and who minted it. A token's name is
    # free text and its Secret goes away on revoke, so the audit log copies
    # both at request time to keep "who is behind this token".
    token_id: str | None = None
    token_creator: str | None = None

    @property
    def id(self) -> str:
        return f"{self.kind}:{self.name}"


REAPER = Actor(kind="mayfly", name="reaper", via="reaper")


class AuditEvent(BaseModel):
    """One row of the audit log: a change someone asked for, and how it went."""

    id: int | None = None
    at: datetime | None = None
    actor: str
    via: str | None = None
    token_id: str | None = None
    token_creator: str | None = None
    # create, extend, destroy, reset_database (or another template action),
    # token.create, token.revoke
    action: str
    instance: str | None = None
    template: str | None = None
    owner: str | None = None
    ok: bool = True
    message: str | None = None
    detail: dict[str, Any] = Field(default_factory=dict)


class ImageRequest(BaseModel):
    # One of: a git ref with a published image ("develop"), or a full image
    # reference from the allowlist ("ghcr.io/ohcnetwork/care:latest").
    ref: str | None = None
    image: str | None = None


class CreateRequest(BaseModel):
    template: str = "care"
    name: str = Field(min_length=1, max_length=40, description="Short label, e.g. login-flow")
    profile: str | None = None
    owner: str | None = Field(
        default=None,
        description="Who the instance is for, e.g. care_fe@feat/login. Defaults to the caller.",
    )
    ttl: str | None = Field(default=None, description="How long to keep it, e.g. 2h. Default 2h; the server sets the maximum.")
    components: dict[str, bool] = Field(default_factory=dict)
    params: dict[str, Any] = Field(default_factory=dict)
    images: dict[str, ImageRequest | str] = Field(default_factory=dict)
    env: dict[str, dict[str, str]] = Field(
        default_factory=dict, description="Env overrides per group, e.g. {'backend': {'KEY': 'v'}}"
    )
    patches: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Raw kustomize patches ({patch, target}); may only target rendered objects.",
    )


class Link(BaseModel):
    name: str
    url: str


class Login(BaseModel):
    username: str
    password: str
    note: str = ""


class TimelineEntry(BaseModel):
    step: str
    title: str
    at: datetime


class ComponentStatus(BaseModel):
    name: str  # Deployment or Job name
    label: str  # what people call it, e.g. "api"
    kind: Literal["Deployment", "Job"]
    ready: bool
    detail: str  # "1/1", "completed", "CrashLoopBackOff"
    problem: str | None = None


class DatabaseInfo(BaseModel):
    """The instance's database on the shared Postgres."""

    golden: str  # template database it's cloned from, and resets to
    cloned_from_existing: bool  # true: warm start; false: this instance built the golden
    building: bool  # the golden is still being built


class Instance(BaseModel):
    id: str
    namespace: str
    template: str
    profile: str | None
    name: str
    owner: str
    created_by: str
    created_at: datetime
    expires_at: datetime
    state: State
    step: str | None = None
    step_title: str | None = None
    step_index: int = 0
    step_count: int = 0
    message: str | None = None
    hosts: dict[str, str] = Field(default_factory=dict)
    app_url: str | None = None
    urls: list[Link] = Field(default_factory=list)
    logins: list[Login] = Field(default_factory=list)
    components_enabled: list[str] = Field(default_factory=list)
    portal_url: str | None = None
    timeline: list[TimelineEntry] = Field(default_factory=list)
    database: DatabaseInfo | None = None
    # Detail only:
    components: list[ComponentStatus] | None = None
    spec: dict[str, Any] | None = None

    @property
    def ttl_left_seconds(self) -> int:
        from datetime import UTC

        return max(0, int((self.expires_at - datetime.now(UTC)).total_seconds()))

    @property
    def lifetime_seconds(self) -> int:
        return max(1, int((self.expires_at - self.created_at).total_seconds()))


class Diagnosis(BaseModel):
    """What an agent needs to act on a failed or slow instance."""

    instance: Instance
    problems: list[str] = Field(default_factory=list)
    events: list[str] = Field(default_factory=list)
    logs: dict[str, str] = Field(default_factory=dict)
