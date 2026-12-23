"""REST API at /v1, for the CLI, CI and Playwright globalSetup.

Same operations and wording as the MCP tools; bearer-token auth only.
"""

from __future__ import annotations

from pydantic import ValidationError
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from .auth import bearer
from .context import Context
from .errors import InvalidSpec, MayflyError
from .models import Actor, CreateRequest


def routes(ctx: Context) -> list[Route]:
    async def actor(request: Request) -> Actor:
        a = await ctx.tokens.verify(bearer(request.headers))
        if a is None:
            raise _Unauthorized()
        # The audit log's "via": our CLI says who it is; anything else
        # (CI scripts, Playwright globalSetup) is plain API.
        cli = request.headers.get("user-agent", "").startswith("mayfly-cli/")
        return a.model_copy(update={"via": "cli" if cli else "api"})

    def handler(fn):
        async def wrapped(request: Request) -> Response:
            try:
                who = await actor(request)
                result = await fn(request, who)
            except _Unauthorized:
                return JSONResponse(
                    {"error": "unauthorized", "message": "Send Authorization: Bearer <token>."},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
            except ValidationError as e:
                return JSONResponse(InvalidSpec(_validation_message(e)).as_dict(), status_code=400)
            except MayflyError as e:
                return JSONResponse(e.as_dict(), status_code=e.status)
            if isinstance(result, Response):
                return result
            return JSONResponse(result)

        return wrapped

    async def templates(request, who):
        return {"templates": [t.summary() for t in ctx.catalog.templates.values()]}

    async def list_instances(request, who):
        q = request.query_params
        items = await ctx.core.list(owner=q.get("owner"), template=q.get("template"))
        return {"instances": [i.model_dump(mode="json") for i in items]}

    async def create(request, who):
        body = await _json(request)
        req = CreateRequest.model_validate(body)
        inst = await ctx.core.create(req, who)
        return JSONResponse(inst.model_dump(mode="json"), status_code=201)

    async def get(request, who):
        detail = request.query_params.get("detail") in ("1", "true", "yes")
        inst = await ctx.core.get(request.path_params["id"], detail=detail)
        return inst.model_dump(mode="json")

    async def wait(request, who):
        timeout = float(request.query_params.get("timeout", "600"))
        d = await ctx.core.wait(request.path_params["id"], timeout=timeout)
        return d.model_dump(mode="json")

    async def extend(request, who):
        body = await _json(request)
        inst = await ctx.core.extend(request.path_params["id"], str(body.get("ttl", "1h")), who)
        return inst.model_dump(mode="json")

    async def reset(request, who):
        inst = await ctx.core.run_action(request.path_params["id"], "reset_database", who)
        return inst.model_dump(mode="json")

    async def action(request, who):
        inst = await ctx.core.run_action(request.path_params["id"], request.path_params["action"], who)
        return inst.model_dump(mode="json")

    async def logs(request, who):
        q = request.query_params
        component = q.get("component")
        if not component:
            raise InvalidSpec("Pass ?component=<name>, e.g. care-backend.")
        text = await ctx.core.logs(request.path_params["id"], component, int(q.get("tail", "200")))
        return Response(text, media_type="text/plain; charset=utf-8")

    async def destroy(request, who):
        inst = await ctx.core.destroy(request.path_params["id"], who)
        return inst.model_dump(mode="json")

    return [
        Route("/templates", handler(templates), methods=["GET"]),
        Route("/instances", handler(list_instances), methods=["GET"]),
        Route("/instances", handler(create), methods=["POST"]),
        Route("/instances/{id}", handler(get), methods=["GET"]),
        Route("/instances/{id}", handler(destroy), methods=["DELETE"]),
        Route("/instances/{id}/wait", handler(wait), methods=["POST", "GET"]),
        Route("/instances/{id}/extend", handler(extend), methods=["POST"]),
        Route("/instances/{id}/reset", handler(reset), methods=["POST"]),
        Route("/instances/{id}/actions/{action}", handler(action), methods=["POST"]),
        Route("/instances/{id}/logs", handler(logs), methods=["GET"]),
    ]


class _Unauthorized(Exception):
    pass


async def _json(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:
        raise InvalidSpec("The request body must be JSON.")
    if not isinstance(body, dict):
        raise InvalidSpec("The request body must be a JSON object.")
    return body


def _validation_message(e: ValidationError) -> str:
    parts = []
    for err in e.errors()[:5]:
        loc = ".".join(str(x) for x in err.get("loc", ()))
        parts.append(f"{loc}: {err.get('msg')}" if loc else err.get("msg", ""))
    return "Invalid request: " + "; ".join(parts)
