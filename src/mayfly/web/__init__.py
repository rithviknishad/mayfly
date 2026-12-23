"""The portal: server-rendered pages (Jinja + htmx) at /.

It calls the same core as the MCP tools and the REST API, so naming, limits
and error wording are identical however an instance is created. People sign
in with GitHub; only logins on `auth.github_allowlist` get in, re-checked on
every request. Single tenant: everyone signed in sees and can act on every
instance. Every POST carries the session's CSRF token.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import re
import secrets
import shlex
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote, urlencode

import jinja2
import yaml
from pydantic import ValidationError
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response, StreamingResponse
from starlette.routing import BaseRoute, Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from .. import __version__, durations, hosts
from ..audit import PAGE
from ..auth import allowed_login
from ..errors import InvalidSpec, MayflyError, NotFound
from ..models import Actor, AuditEvent, CreateRequest, Instance

log = logging.getLogger("mayfly.web")
HERE = Path(__file__).parent
# Offered up to the configured max_ttl, so a deployment that allows
# long-lived instances (e.g. 30d) offers them without a code change.
TTL_CHOICES = ["30m", "1h", "2h", "4h", "8h", "12h", "24h", "3d", "7d", "14d", "30d"]
EXTEND_CHOICES = ["1h", "2h", "4h", "8h", "24h", "7d", "30d"]
LIVE = ("provisioning", "seeding", "ready", "failed")

SECURITY_HEADERS = {
    # No inline scripts anywhere; inline style attributes only for widths.
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
}


def _iso(dt: datetime | None) -> str:
    if not dt:
        return ""
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _clock(dt: datetime | None) -> str:
    if not dt:
        return ""
    dt = dt.astimezone(UTC)
    if dt.date() == datetime.now(UTC).date():
        return dt.strftime("%H:%M")
    return dt.strftime("%d %b %H:%M")


def _stamp(dt: datetime | str | None) -> str:
    """History rows: seconds matter, and the log is kept for years. Takes
    the ISO strings stored in an event's detail too."""
    if not dt:
        return ""
    if isinstance(dt, str):
        dt = datetime.fromisoformat(dt.replace("Z", "+00:00"))
    dt = dt.astimezone(UTC)
    if dt.year == datetime.now(UTC).year:
        return dt.strftime("%d %b %H:%M:%S")
    return dt.strftime("%d %b %Y %H:%M")


def _summary(ev: AuditEvent) -> str:
    """One line for a history row; the full record is under Details."""
    d = ev.detail or {}
    if ev.action == "create":
        if d.get("reused"):
            return "returned the existing live instance (same owner and name)"
        parts = [d.get("profile") or (d.get("request") or {}).get("profile") or "custom profile"]
        if d.get("ttl"):
            parts.append(d["ttl"])
        db = d.get("database") or {}
        if db:
            parts.append("warm database" if db.get("cloned_from_existing") else "cold build")
        return " · ".join(parts)
    if ev.action == "extend":
        until = d.get("expires_at")
        text = f"+{d.get('ttl')}"
        if until:
            text += f", until {_stamp(until)} UTC"
        return text + (" (capped at the maximum lifetime)" if d.get("capped") else "")
    if ev.action == "destroy":
        return d.get("reason") or ""
    if ev.action.startswith("token."):
        return d.get("name") or d.get("token_id") or ""
    return ""


def _detail_yaml(ev: AuditEvent) -> str:
    return yaml.safe_dump(ev.detail, sort_keys=False, allow_unicode=True, width=100) if ev.detail else ""


def _dur(seconds: int | float) -> str:
    return durations.fmt(timedelta(seconds=int(seconds)))


def _urlpath(url: str) -> str:
    rest = url.split("://", 1)[-1]
    _, slash, path = rest.partition("/")
    return slash + path if slash else "/"


def _safe_next(value: str | None) -> str:
    if value and value.startswith("/") and not value.startswith("//") and "\\" not in value:
        return value
    return "/instances"


def _is_htmx(request: Request) -> bool:
    return request.headers.get("hx-request") == "true"


def _parse_env(text: str, group: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        key = key.strip()
        if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise InvalidSpec(f"Line {n} of the {group} env overrides needs the form KEY=value.")
        out[key] = value.strip()
    return out


class Portal:
    def __init__(self, ctx):
        self.ctx = ctx
        self.cfg = ctx.cfg
        env = jinja2.Environment(
            loader=jinja2.FileSystemLoader(str(HERE / "templates")),
            autoescape=jinja2.select_autoescape(["html"]),
            trim_blocks=True,
            lstrip_blocks=True,
        )
        env.filters.update(iso=_iso, clock=_clock, stamp=_stamp, dur=_dur, urlpath=_urlpath)
        env.globals.update(
            pct=self._pct,
            who=self._who,
            host=self._host,
            can_reset=self._can_reset,
            has_action=self._has_action,
            summary=_summary,
            detail_yaml=_detail_yaml,
            v=__version__,
        )
        self.templates = Jinja2Templates(env=env)

    # --- helpers ----------------------------------------------------------------

    def _pct(self, inst: Instance) -> str:
        return f"{100 * inst.ttl_left_seconds / inst.lifetime_seconds:.1f}"

    def _who(self, inst: Instance, login: str | None) -> str:
        kind, _, name = inst.created_by.partition(":")
        if kind == "github":
            return "you" if login and name.lower() == login.lower() else "person"
        if kind == "token":
            return "agent"
        return "owner"

    def _host(self, inst: Instance) -> str:
        return next(iter(inst.hosts.values()), inst.id)

    def _has_action(self, inst: Instance, action: str) -> bool:
        tpl = self.ctx.catalog.templates.get(inst.template)
        return bool(tpl and action in tpl.actions)

    def _can_reset(self, inst: Instance) -> bool:
        tpl = self.ctx.catalog.templates.get(inst.template)
        return bool(tpl and "reset_database" in tpl.actions and inst.state == "ready")

    def login_of(self, request: Request) -> str | None:
        login = request.session.get("login")
        if not login:
            return None
        if allowed_login(self.cfg, login) or (self.cfg.dev_login and login == self.cfg.dev_login):
            return login
        request.session.clear()  # removed from the allowlist since signing in
        return None

    def _start_session(self, request: Request, login: str) -> None:
        request.session.clear()
        request.session["login"] = login
        request.session["csrf"] = secrets.token_urlsafe(24)

    def render(self, request: Request, name: str, context: dict | None = None, status: int = 200, headers: dict | None = None) -> Response:
        login = self.login_of(request)
        ctx = {
            "login": login,
            "csrf": request.session.get("csrf", "") if login else "",
            "flash": request.session.pop("flash", None) if not name.startswith("_") else None,
            "public_url": self.cfg.public_url,
            "path": request.url.path,
        }
        ctx.update(context or {})
        resp = self.templates.TemplateResponse(request, name, ctx, status_code=status)
        resp.headers.update(SECURITY_HEADERS)
        if headers:
            resp.headers.update(headers)
        return resp

    def actor(self, login: str) -> Actor:
        return Actor(kind="github", name=login, via="portal")

    def page(self, fn):
        async def wrapped(request: Request) -> Response:
            login = self.login_of(request)
            if not login:
                if _is_htmx(request):
                    return Response(status_code=401, headers={"HX-Redirect": "/login"})
                target = request.url.path + (f"?{request.url.query}" if request.url.query else "")
                return RedirectResponse(f"/login?next={quote(target, safe='')}", status_code=303)
            return await fn(request, login)

        return wrapped

    def action(self, fn):
        async def wrapped(request: Request) -> Response:
            login = self.login_of(request)
            if not login:
                if _is_htmx(request):
                    return Response(status_code=401, headers={"HX-Redirect": "/login"})
                return RedirectResponse("/login", status_code=303)
            form = await request.form()
            sent = request.headers.get("x-csrf-token") or form.get("csrf") or ""
            expected = request.session.get("csrf", "")
            if not expected or not hmac.compare_digest(str(sent).encode(), expected.encode()):
                return Response(
                    "This form expired. Reload the page and try again.",
                    status_code=403,
                    media_type="text/plain",
                    headers=SECURITY_HEADERS,
                )
            return await fn(request, login, form)

        return wrapped

    def done(self, request: Request, message: str, ok: bool = True, redirect: str | None = None) -> Response:
        """Answer an action: a flash message for htmx, or a redirect with one."""
        flash = {"ok": ok, "text": message}
        if _is_htmx(request):
            headers = {"HX-Trigger": "mayfly-changed"}
            if redirect:
                request.session["flash"] = flash
                return Response(status_code=204, headers={"HX-Redirect": redirect})
            return self.render(request, "_flash.html", {"flash": flash}, headers=headers)
        request.session["flash"] = flash
        return RedirectResponse(redirect or request.headers.get("referer") or "/instances", status_code=303)

    async def _counts(self, login: str) -> tuple[int, int]:
        items = [i for i in await self.ctx.core.list() if i.state in LIVE]
        mine = [i for i in items if i.owner == f"github:{login}"]
        return len(mine), len(items)

    # --- sign-in ----------------------------------------------------------------

    async def login_page(self, request: Request) -> Response:
        nxt = _safe_next(request.query_params.get("next"))
        if self.login_of(request):
            return RedirectResponse(nxt, status_code=303)
        who = request.query_params.get("who", "")
        who = who if re.fullmatch(r"[A-Za-z0-9-]{1,39}", who) else ""
        return self.render(
            request,
            "login.html",
            {
                "next": nxt,
                "error": request.query_params.get("error"),
                "who": who,
                "github": self.ctx.github.configured,
                "dev_login": self.cfg.dev_login,
            },
        )

    async def dev_login(self, request: Request) -> Response:
        if not self.cfg.dev_login:
            return Response("Not found", status_code=404)
        nxt = _safe_next(request.query_params.get("next"))
        self._start_session(request, self.cfg.dev_login)
        return RedirectResponse(nxt, status_code=303)

    async def github_login(self, request: Request) -> Response:
        if not self.ctx.github.configured:
            return RedirectResponse("/login?error=not-configured", status_code=303)
        state = secrets.token_urlsafe(24)
        request.session["oauth_state"] = state
        request.session["next"] = _safe_next(request.query_params.get("next"))
        return RedirectResponse(self.ctx.github.authorize_url(state), status_code=302)

    async def github_callback(self, request: Request) -> Response:
        expected = request.session.pop("oauth_state", None)
        nxt = _safe_next(request.session.pop("next", None))
        state = request.query_params.get("state", "")
        code = request.query_params.get("code", "")
        if not expected or not code or not hmac.compare_digest(state.encode(), expected.encode()):
            return RedirectResponse("/login?error=state", status_code=303)
        try:
            login = await self.ctx.github.login_for(code)
        except MayflyError:
            return RedirectResponse("/login?error=github", status_code=303)
        except Exception:
            return RedirectResponse("/login?error=github", status_code=303)
        if not allowed_login(self.cfg, login):
            request.session.clear()
            return RedirectResponse(f"/login?{urlencode({'error': 'not-allowed', 'who': login})}", status_code=303)
        self._start_session(request, login)
        return RedirectResponse(nxt, status_code=303)

    async def logout(self, request: Request, login: str, form) -> Response:
        request.session.clear()
        return RedirectResponse("/login", status_code=303)

    # --- instances --------------------------------------------------------------

    async def _rows_context(self, request: Request, login: str) -> dict:
        show = request.query_params.get("show", "all")
        if show not in ("all", "mine", "agents"):
            show = "all"
        items = await self.ctx.core.list()
        live = [i for i in items if i.state in LIVE]
        if show == "mine":
            items = [i for i in items if i.owner == f"github:{login}" or i.created_by.lower() == f"github:{login}".lower()]
        elif show == "agents":
            items = [i for i in items if i.created_by.startswith("token:")]
        return {
            "items": items,
            "show": show,
            "live_count": len(live),
            "cap": self.cfg.limits.max_instances,
        }

    async def instances(self, request: Request, login: str) -> Response:
        return self.render(request, "instances.html", await self._rows_context(request, login))

    async def rows(self, request: Request, login: str) -> Response:
        return self.render(request, "_rows.html", await self._rows_context(request, login))

    # --- new instance -----------------------------------------------------------

    def _template_for(self, name: str | None):
        cat = self.ctx.catalog.templates
        if name in cat:
            return cat[name]
        if "care" in cat:
            return cat["care"]
        return next(iter(cat.values()), None)

    def _fields_context(self, values: dict, reset_components: bool) -> dict:
        tpl = self._template_for(values.get("template"))
        if tpl is None:
            return {"tpl": None}
        pname = values.get("profile")
        if pname not in tpl.profiles:
            pname = tpl.default_profile or next(iter(tpl.profiles), "")
        profile = tpl.profiles.get(pname)
        if reset_components or values.get("components-present") != "1":
            chosen = set(profile.components if profile else [])
        else:
            chosen = {c for c in tpl.components if values.get(f"component.{c}")}
        max_ttl = self.cfg.limits.td("max_ttl")
        choices = [t for t in TTL_CHOICES if durations.parse(t) <= max_ttl]
        default_ttl = (profile.ttl if profile and profile.ttl else None) or self.cfg.limits.default_ttl
        if default_ttl not in choices:
            choices.append(default_ttl)
            choices.sort(key=lambda t: durations.parse(t))
        ttl = values.get("ttl") if values.get("ttl") in choices and not reset_components else default_ttl
        return {
            "tpl": tpl,
            "profile_name": pname,
            "profile": profile,
            "chosen": chosen,
            "ttl_choices": choices,
            "ttl": ttl,
            "form": values,
            "max_ttl": self.cfg.limits.max_ttl,
            "max_lifetime": self.cfg.limits.max_lifetime,
        }

    def _request_from(self, values: dict) -> tuple[dict, object]:
        """Form values -> a CreateRequest-shaped dict (only what differs from
        the profile, so the CLI/MCP equivalents stay short)."""
        tpl = self._template_for(values.get("template"))
        if tpl is None:
            raise InvalidSpec("No templates are loaded.")
        req: dict = {"template": tpl.name, "name": (values.get("name") or "").strip()}
        pname = values.get("profile") or tpl.default_profile
        if pname:
            req["profile"] = pname
        if (values.get("owner") or "").strip():
            req["owner"] = values["owner"].strip()
        if values.get("ttl"):
            req["ttl"] = values["ttl"]
        profile = tpl.profiles.get(pname) if pname else None
        defaults = set(profile.components if profile else [])
        if values.get("components-present") == "1":
            comps = {}
            for c in tpl.components:
                on = bool(values.get(f"component.{c}"))
                if on != (c in defaults):
                    comps[c] = on
            if comps:
                req["components"] = comps
        images = {s: values[f"image.{s}"].strip() for s in tpl.images if (values.get(f"image.{s}") or "").strip()}
        if images:
            req["images"] = images
        env = {}
        for group in tpl.env:
            parsed = _parse_env(values.get(f"env.{group}") or "", group)
            if parsed:
                env[group] = parsed
        if env:
            req["env"] = env
        raw = (values.get("patches") or "").strip()
        if raw:
            try:
                patches = yaml.safe_load(raw)
            except yaml.YAMLError as e:
                raise InvalidSpec(f"The raw patches aren't valid YAML: {str(e).splitlines()[0]}")
            if not isinstance(patches, list):
                raise InvalidSpec("Raw patches must be a YAML list of {patch, target} items.")
            req["patches"] = patches
        return req, tpl

    def _cli(self, req: dict) -> str:
        parts = ["mayfly", "create", req["template"], "--name", req.get("name") or "<name>"]
        for flag in ("profile", "owner", "ttl"):
            if req.get(flag):
                parts += [f"--{flag}", req[flag]]
        for c, on in (req.get("components") or {}).items():
            parts += ["--component" if on else "--no-component", c]
        for slot, ref in (req.get("images") or {}).items():
            parts += ["--image", f"{slot}={ref}"]
        for group, values in (req.get("env") or {}).items():
            for k, v in values.items():
                parts += ["--env", f"{group}.{k}={v}"]
        if req.get("patches"):
            parts += ["--patches", "patches.yaml"]
        lines, cur = [], ""
        for p in parts:
            q = shlex.quote(p) if p != "<name>" else p
            if cur and len(cur) + len(q) > 60 and q.startswith("--"):
                lines.append(cur)
                cur = "  " + q
            else:
                cur = f"{cur} {q}" if cur else q
        lines.append(cur)
        return " \\\n".join(lines)

    async def new(self, request: Request, login: str) -> Response:
        values = dict(request.query_params)
        return self.render(request, "new.html", {"values": values, "fields": self._fields_context(values, True), "templates_list": list(self.ctx.catalog.templates.values())})

    async def fields(self, request: Request, login: str) -> Response:
        values = dict(request.query_params)
        return self.render(
            request,
            "_fields.html",
            {"values": values, "fields": self._fields_context(values, True)},
            headers={"HX-Trigger-After-Settle": "fields-changed"},
        )

    async def preview(self, request: Request, login: str, form) -> Response:
        values = {k: v for k, v in form.items() if isinstance(v, str)}
        error = None
        tab = values.get("preview_tab") if values.get("preview_tab") in ("cli", "mcp", "yaml") else "cli"
        try:
            req, tpl = self._request_from(values)
        except MayflyError as e:
            error = str(e)
            tpl = self._template_for(values.get("template"))
            req = {"template": tpl.name if tpl else "", "name": values.get("name", "")}
        name = req.get("name") or ""
        head = None
        if tpl and hosts.slugify(name):
            try:
                ident = hosts.make_id(self.cfg.hosts, tpl.name, name, suffix="xxxx")
                fqdn = next(iter(hosts.strategy(self.cfg.hosts).hosts(ident, tpl.hosts).values()))
                head, _, tail = fqdn.partition("xxxx")
                head = (head, tail)
            except MayflyError:
                head = None
        mine, total = await self._counts(login)
        mcp_args = {k: v for k, v in req.items()}
        return self.render(
            request,
            "_preview.html",
            {
                "host_parts": head,
                "zone": self.cfg.hosts.zone,
                "error": error,
                "cli": self._cli(req),
                "mcp": json.dumps({"tool": "create_instance", "arguments": mcp_args}, indent=2),
                "yaml": yaml.safe_dump(req, sort_keys=False, allow_unicode=True),
                "tab": tab,
                "mine": mine,
                "total": total,
                "per_owner": self.cfg.limits.max_per_owner,
                "cap": self.cfg.limits.max_instances,
            },
        )

    async def create(self, request: Request, login: str, form) -> Response:
        values = {k: v for k, v in form.items() if isinstance(v, str)}
        try:
            req, _tpl = self._request_from(values)
            inst = await self.ctx.core.create(CreateRequest.model_validate(req), self.actor(login))
        except (MayflyError, ValidationError) as e:
            msg = str(e) if isinstance(e, MayflyError) else _validation_message(e)
            return self.render(
                request,
                "new.html",
                {
                    "values": values,
                    "fields": self._fields_context(values, False),
                    "templates_list": list(self.ctx.catalog.templates.values()),
                    "error": msg,
                },
                status=400,
            )
        request.session["flash"] = {"ok": True, "text": f"Created {inst.name}. It's provisioning now; this page updates as it goes."}
        return RedirectResponse(f"/i/{inst.id}", status_code=303)

    # --- one instance -----------------------------------------------------------

    async def _live_context(self, ident: str) -> dict | None:
        try:
            inst = await self.ctx.core.get(ident, detail=True)
        except NotFound:
            return None
        diag = None
        if inst.state == "failed":
            try:
                diag = await self.ctx.core.diagnose(ident)
            except MayflyError:
                diag = None
        spec_yaml = yaml.safe_dump(inst.spec, sort_keys=False) if inst.spec else None
        return {"inst": inst, "diag": diag, "spec_yaml": spec_yaml}

    async def _history_of(self, ident: str) -> tuple[list[AuditEvent], str | None]:
        """Everything recorded about one instance, oldest first."""
        if not _id_like(ident):
            return [], None
        try:
            return await self.ctx.audit.query(instance=ident, limit=1000, oldest_first=True), None
        except Exception:
            log.exception("history of %s", ident)
            return [], "The audit log isn't reachable right now, so this history may be incomplete."

    async def detail(self, request: Request, login: str) -> Response:
        ident = request.path_params["id"]
        live = await self._live_context(ident)
        events, history_error = await self._history_of(ident)
        if live is None:
            context = {"ident": ident, "gone_page": True, "history_error": history_error, **_gone_context(events)}
            return self.render(request, "gone.html", context, status=404)
        inst = live["inst"]
        comps = inst.components or []
        first = next((c.name for c in comps if c.label == "api"), None) or next((c.name for c in comps if c.kind == "Deployment"), None)
        max_ttl = self.cfg.limits.td("max_ttl")
        extend = [t for t in EXTEND_CHOICES if durations.parse(t) <= max_ttl]
        return self.render(
            request,
            "instance.html",
            {**live, "log_component": first, "ttl_choices": extend, "events": events[::-1], "history_error": history_error},
        )

    async def status(self, request: Request, login: str) -> Response:
        ident = request.path_params["id"]
        live = await self._live_context(ident)
        if live is None:
            return self.render(request, "_gone.html", {"ident": ident})
        return self.render(request, "_live.html", live)

    async def logs(self, request: Request, login: str) -> Response:
        ident = request.path_params["id"]
        component = request.query_params.get("component", "")
        try:
            text = await self.ctx.core.logs(ident, component, 300)
            error = None
        except MayflyError as e:
            text, error = "", str(e)
        return self.render(request, "_logs.html", {"text": text, "error": error, "component": component})

    async def extend(self, request: Request, login: str, form) -> Response:
        ident = request.path_params["id"]
        ttl = str(form.get("ttl") or "1h")
        try:
            inst = await self.ctx.core.extend(ident, ttl, self.actor(login))
        except MayflyError as e:
            return self.done(request, str(e), ok=False)
        note = f" {inst.message}" if inst.message else ""
        return self.done(request, f"Extended {inst.name} by {ttl}. It now expires at {_clock(inst.expires_at)} UTC.{note}")

    async def reset(self, request: Request, login: str, form) -> Response:
        ident = request.path_params["id"]
        try:
            inst = await self.ctx.core.run_action(ident, "reset_database", self.actor(login))
        except MayflyError as e:
            return self.done(request, str(e), ok=False)
        return self.done(request, f"Reset the database of {inst.name} to its just-provisioned state.")

    async def destroy(self, request: Request, login: str, form) -> Response:
        ident = request.path_params["id"]
        try:
            inst = await self.ctx.core.destroy(ident, self.actor(login))
        except MayflyError as e:
            return self.done(request, str(e), ok=False)
        redirect = "/instances" if form.get("from") == "detail" else None
        return self.done(request, f"Destroying {inst.name}. Its URL stops working in a few seconds.", redirect=redirect)

    # --- catalogue and tokens ---------------------------------------------------

    async def templates_page(self, request: Request, login: str) -> Response:
        return self.render(request, "templates.html", {"catalog": list(self.ctx.catalog.templates.values())})

    async def tokens(self, request: Request, login: str, new_token: str | None = None, new_name: str | None = None, error: str | None = None) -> Response:
        items = await self.ctx.tokens.list()
        resp = self.render(
            request,
            "tokens.html",
            {"items": items, "new_token": new_token, "new_name": new_name, "error": error},
            status=400 if error else 200,
        )
        if new_token:
            resp.headers["Cache-Control"] = "no-store"
        return resp

    async def tokens_page(self, request: Request, login: str) -> Response:
        return await self.tokens(request, login)

    async def token_create(self, request: Request, login: str, form) -> Response:
        name = str(form.get("name") or "").strip()
        try:
            token, info = await self.ctx.tokens.create(name, self.actor(login))
        except MayflyError as e:
            return await self.tokens(request, login, error=str(e))
        return await self.tokens(request, login, new_token=token, new_name=info.name)

    async def token_revoke(self, request: Request, login: str, form) -> Response:
        try:
            await self.ctx.tokens.revoke(request.path_params["id"], self.actor(login))
        except MayflyError as e:
            return self.done(request, str(e), ok=False, redirect="/tokens")
        request.session["flash"] = {"ok": True, "text": "Revoked the token. Anything still using it gets 401 from now on."}
        return RedirectResponse("/tokens", status_code=303)

    # --- history ----------------------------------------------------------------

    async def history(self, request: Request, login: str) -> Response:
        q = request.query_params
        filters = {k: (q.get(k) or "").strip()[:200] for k in ("who", "action", "via", "instance")}
        failed = q.get("failed") == "1"
        before = int(q["before"]) if (q.get("before") or "").isdigit() else None
        events: list[AuditEvent] = []
        facets: dict[str, list[str]] = {"who": [], "action": [], "via": []}
        error = None
        if not self.ctx.audit.enabled:
            error = "The audit log lives on the shared Postgres, which isn't configured here (database.host)."
        else:
            try:
                events = await self.ctx.audit.query(
                    **{k: v or None for k, v in filters.items()}, failed=failed, before=before, limit=PAGE + 1
                )
                facets = await self.ctx.audit.facets()
            except Exception:
                log.exception("history page")
                error = "The audit log isn't reachable right now. Try again in a minute."
        more = len(events) > PAGE
        events = events[:PAGE]
        me = f"github:{login}"
        if me not in facets["who"]:
            facets["who"] = sorted([*facets["who"], me])
        kept = {k: v for k, v in filters.items() if v}
        if failed:
            kept["failed"] = "1"
        return self.render(
            request,
            "history.html",
            {
                "events": events,
                "facets": facets,
                "filters": filters,
                "failed": failed,
                "me": me,
                "error": error,
                "filtered": bool(kept),
                "older": f"/history?{urlencode({**kept, 'before': events[-1].id})}" if more and events else None,
                "newest": f"/history?{urlencode(kept)}" if before else None,
            },
        )

    # --- live updates -----------------------------------------------------------

    async def events(self, request: Request) -> Response:
        if not self.login_of(request):
            return Response(status_code=401)

        async def stream():
            with self.ctx.hub.subscribe() as q:
                yield ": connected\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        ident = await asyncio.wait_for(q.get(), timeout=15)
                    except TimeoutError:
                        yield ": ping\n\n"
                        continue
                    yield f"event: changed\ndata: {ident}\n\n"

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    async def root(self, request: Request) -> Response:
        return RedirectResponse("/instances" if self.login_of(request) else "/login", status_code=303)


def _id_like(ident: str) -> bool:
    """Instance ids are DNS labels; anything else can't be in the log."""
    return bool(re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", ident))


def _gone_context(events: list[AuditEvent]) -> dict:
    """What a gone instance's page shows: the last state recorded at
    destroy, the request it was created with, and how it ended."""
    created = next((e for e in events if e.action == "create" and e.ok), None)
    ended = next((e for e in reversed(events) if e.action == "destroy" and e.ok), None)
    final = (ended.detail.get("final") if ended else None) or {}
    request = final.get("request") or ((created.detail.get("request") if created else None) or None)
    return {
        "events": events[::-1],
        "created": created,
        "ended": ended,
        "final": final,
        "request_yaml": yaml.safe_dump(request, sort_keys=False, allow_unicode=True) if request else None,
    }


def _validation_message(e: ValidationError) -> str:
    parts = []
    for err in e.errors()[:5]:
        loc = ".".join(str(x) for x in err.get("loc", ()))
        parts.append(f"{loc}: {err.get('msg')}" if loc else err.get("msg", ""))
    return "Check the form: " + "; ".join(parts)


def routes(ctx) -> list[BaseRoute]:
    p = Portal(ctx)
    return [
        Route("/", p.root, methods=["GET"]),
        Route("/login", p.login_page, methods=["GET"]),
        Route("/auth/dev", p.dev_login, methods=["GET"]),
        Route("/auth/github/login", p.github_login, methods=["GET"]),
        Route("/auth/github/callback", p.github_callback, methods=["GET"]),
        Route("/logout", p.action(p.logout), methods=["POST"]),
        Route("/instances", p.page(p.instances), methods=["GET"]),
        Route("/instances/rows", p.page(p.rows), methods=["GET"]),
        Route("/new", p.page(p.new), methods=["GET"]),
        Route("/new", p.action(p.create), methods=["POST"]),
        Route("/new/fields", p.page(p.fields), methods=["GET"]),
        Route("/new/preview", p.action(p.preview), methods=["POST"]),
        Route("/i/{id}", p.page(p.detail), methods=["GET"]),
        Route("/i/{id}/status", p.page(p.status), methods=["GET"]),
        Route("/i/{id}/logs", p.page(p.logs), methods=["GET"]),
        Route("/i/{id}/extend", p.action(p.extend), methods=["POST"]),
        Route("/i/{id}/reset", p.action(p.reset), methods=["POST"]),
        Route("/i/{id}/destroy", p.action(p.destroy), methods=["POST"]),
        Route("/templates", p.page(p.templates_page), methods=["GET"]),
        Route("/tokens", p.page(p.tokens_page), methods=["GET"]),
        Route("/tokens", p.action(p.token_create), methods=["POST"]),
        Route("/tokens/{id}/revoke", p.action(p.token_revoke), methods=["POST"]),
        Route("/history", p.page(p.history), methods=["GET"]),
        Route("/events", p.events, methods=["GET"]),
        Mount("/static", StaticFiles(directory=str(HERE / "static")), name="static"),
    ]
