"""MCP tools at /mcp (streamable HTTP, bearer token).

Tool descriptions are written for agents: when to call, what comes back, and
what to do next. They share wording with the REST API and the portal because
all three call the same core.
"""

from __future__ import annotations

from typing import Any

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import AccessToken, TokenVerifier
from fastmcp.server.dependencies import get_access_token

from .context import Context
from .errors import MayflyError
from .models import Actor, CreateRequest

INSTRUCTIONS = """\
Mayfly creates throwaway app instances (CARE by default) on a Kubernetes
cluster. Each instance has its own namespace, a fresh database, a public
https URL and an expiry time, after which it is deleted automatically.

Typical flow: list_instances(owner=...) to reuse one you already have, else
create_instance, then wait_until_ready, then use app_url. Call
reset_database before each test run instead of creating a new instance, and
destroy_instance when you're done. Set `owner` to <repo>@<branch> so parallel
worktrees don't collide. Slots are shared and capped, so never retry
create_instance in a loop: read the error, it says what to do.
"""


class Verifier(TokenVerifier):
    def __init__(self, ctx: Context):
        super().__init__(base_url=ctx.cfg.public_url)
        self.ctx = ctx

    async def verify_token(self, token: str) -> AccessToken | None:
        actor = await self.ctx.tokens.verify(token)
        if actor is None:
            return None
        claims = {"kind": actor.kind, "token_id": actor.token_id, "token_creator": actor.token_creator}
        return AccessToken(token=token, client_id=actor.name, scopes=[], claims=claims)


def _actor() -> Actor:
    tok = get_access_token()
    if tok is None:
        raise ToolError("Not authenticated.")
    claims = tok.claims or {}
    return Actor(
        kind="token",
        name=tok.client_id,
        via="mcp",
        token_id=claims.get("token_id"),
        token_creator=claims.get("token_creator"),
    )


def _err(e: MayflyError) -> ToolError:
    return ToolError(str(e))


def build(ctx: Context) -> FastMCP:
    mcp = FastMCP(name="mayfly", instructions=INSTRUCTIONS, auth=Verifier(ctx))
    core = ctx.core

    @mcp.tool
    async def list_templates() -> dict[str, Any]:
        """List templates with their profiles, components, image slots and env groups.

        Cheap. Call it first if you need anything beyond the default CARE
        `playwright` profile.
        """
        return {"templates": [t.summary() for t in ctx.catalog.templates.values()]}

    @mcp.tool
    async def create_instance(
        name: str,
        template: str = "care",
        profile: str | None = None,
        owner: str | None = None,
        ttl: str | None = None,
        components: dict[str, bool] | None = None,
        images: dict[str, str] | None = None,
        env: dict[str, dict[str, str]] | None = None,
        patches: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Create an instance and return immediately while it provisions.

        name: short label, e.g. "login-flow".
        owner: who it's for, e.g. "care_fe@feat/passkey-login". The same
          owner + name returns the existing live instance instead of a new one.
        profile: for CARE, "playwright" (default: SPA + API + fixtures),
          "playwright-backend" (API only, for a local care_fe checkout),
          "demo", "empty", or "passkeys" (passkey sign-in plugs baked in).
        ttl: e.g. "1h". Default 2h. The server sets the maximum (an error
          names it). Ask for days only when people will keep using the
          instance; extend later if needed.
        components: switch template components on/off, e.g. {"fixtures": false}.
        images: per slot, a git ref with a published image ("develop") or a
          full allowlisted image reference.
        env: overrides per env group, e.g. {"backend": {"KEY": "value"}}.
          Values may use {{host}} and {{origin}}. Env values aren't secret.

        Returns the instance with id, app_url, expires_at and state. Then
        call wait_until_ready(id).
        """
        try:
            req = CreateRequest(
                template=template,
                name=name,
                profile=profile,
                owner=owner,
                ttl=ttl,
                components=components or {},
                images=images or {},
                env=env or {},
                patches=patches or [],
            )
            inst = await core.create(req, _actor())
        except MayflyError as e:
            raise _err(e)
        return inst.model_dump(mode="json")

    @mcp.tool
    async def wait_until_ready(id: str, timeout_seconds: int = 300) -> dict[str, Any]:
        """Block until the instance is ready or has failed (or the timeout passes).

        A cold CARE instance takes a few minutes (migrations + fixtures). If
        state is still provisioning/seeding when this returns, call it again.
        On failure the result lists problems, warning events and log tails:
        read them before doing anything else.
        """
        try:
            d = await core.wait(id, timeout=timeout_seconds)
        except MayflyError as e:
            raise _err(e)
        return d.model_dump(mode="json")

    @mcp.tool
    async def get_instance(id: str) -> dict[str, Any]:
        """Instance details: state, URLs, fixture logins, expiry, per-component status."""
        try:
            return (await core.get(id, detail=True)).model_dump(mode="json")
        except MayflyError as e:
            raise _err(e)

    @mcp.tool
    async def list_instances(owner: str | None = None, template: str | None = None) -> dict[str, Any]:
        """List live instances, optionally only one owner's. Check this before creating."""
        items = await core.list(owner=owner, template=template)
        return {"instances": [i.model_dump(mode="json") for i in items]}

    @mcp.tool
    async def extend_instance(id: str, ttl: str = "1h") -> dict[str, Any]:
        """Push the expiry later by `ttl`, within the server's per-extension and total-lifetime limits."""
        try:
            return (await core.extend(id, ttl, _actor())).model_dump(mode="json")
        except MayflyError as e:
            raise _err(e)

    @mcp.tool
    async def reset_database(id: str) -> dict[str, Any]:
        """Put the database back to its just-provisioned state (migrated + fixtures).

        Takes seconds. Use it before each test run instead of creating a new
        instance. Returns when the reset is done and workers are back.
        """
        try:
            return (await core.run_action(id, "reset_database", _actor())).model_dump(mode="json")
        except MayflyError as e:
            raise _err(e)

    @mcp.tool
    async def get_logs(id: str, component: str, tail: int = 200) -> str:
        """Last lines of one component's logs, e.g. care-backend, care-celery, migrate, seed."""
        try:
            return await core.logs(id, component, tail)
        except MayflyError as e:
            raise _err(e)

    @mcp.tool
    async def destroy_instance(id: str) -> dict[str, Any]:
        """Delete the instance now: its DNS record, namespace, database and everything else."""
        try:
            return (await core.destroy(id, _actor())).model_dump(mode="json")
        except MayflyError as e:
            raise _err(e)

    return mcp
