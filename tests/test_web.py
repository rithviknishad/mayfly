"""Portal tests against a fake core: no cluster, no GitHub."""

from __future__ import annotations

import contextlib
import re
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import asyncio
import pytest
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.testclient import TestClient

from mayfly import web
from mayfly.auth import TokenInfo
from mayfly.config import AuthConfig, Config
from mayfly.errors import InvalidSpec, NotFound
from mayfly.models import AuditEvent, ComponentStatus, Diagnosis, Instance, Link, Login, TimelineEntry
from mayfly.templates import Catalog


def _inst(ident, name, state="ready", created_by="token:avocado-agents", owner="care_fe@feat/login", minutes_left=100, life=180):
    now = datetime.now(UTC).replace(microsecond=0)
    return Instance(
        id=ident,
        namespace=ident,
        template="care",
        profile="playwright",
        name=name,
        owner=owner,
        created_by=created_by,
        created_at=now - timedelta(minutes=life - minutes_left),
        expires_at=now + timedelta(minutes=minutes_left),
        state=state,
        step="seed" if state == "seeding" else None,
        step_title="Fixtures" if state == "seeding" else None,
        step_index=2,
        step_count=4,
        message="api: CrashLoopBackOff" if state == "failed" else None,
        hosts={"app": f"{ident}.rithviknishad.dev"},
        app_url=f"https://{ident}.rithviknishad.dev",
        urls=[Link(name="App", url=f"https://{ident}.rithviknishad.dev/")],
        logins=[Login(username="care-doctor", password="Ohcn@123", note="doctor")],
        portal_url=f"https://mayfly.rithviknishad.dev/i/{ident}",
        timeline=[TimelineEntry(step="created", title="Namespace and DNS", at=now)],
    )


class FakeCore:
    def __init__(self):
        self.items = {
            "mf-care-login-flow-k3x9": _inst("mf-care-login-flow-k3x9", "login-flow"),
            "mf-care-abdm-demo-p2qd": _inst("mf-care-abdm-demo-p2qd", "abdm-demo", "seeding", "github:rithviknishad", "github:rithviknishad"),
            "mf-care-plug-try-x81m": _inst("mf-care-plug-try-x81m", "plug-try", "failed", minutes_left=12),
        }
        self.created = []
        self.extended = []

    async def list(self, owner=None, template=None):
        return [i for i in self.items.values() if (owner is None or i.owner == owner)]

    async def get(self, ident, detail=False):
        if ident not in self.items:
            raise NotFound(f"No instance {ident!r}.")
        inst = self.items[ident].model_copy()
        if detail:
            inst.components = [
                ComponentStatus(name="care-backend", label="api", kind="Deployment", ready=True, detail="1/1"),
                ComponentStatus(name="seed", label="seed job", kind="Job", ready=True, detail="completed"),
            ]
            inst.spec = {"template": "care", "name": inst.name}
        return inst

    async def create(self, req, actor):
        self.created.append((req, actor))
        if req.name == "boom":
            raise InvalidSpec("All 3 instance slots are in use.", hint="Destroy one.")
        inst = _inst("mf-care-new-one-abcd", req.name, "provisioning", actor.id, req.owner or actor.id)
        self.items[inst.id] = inst
        return inst

    async def extend(self, ident, ttl, actor):
        self.extended.append((ident, ttl, actor))
        return await self.get(ident)

    async def run_action(self, ident, action, actor):
        return await self.get(ident)

    async def destroy(self, ident, actor):
        inst = await self.get(ident)
        inst.state = "destroying"
        return inst

    async def logs(self, ident, component, tail=200):
        return "line one\nline two\n"

    async def diagnose(self, ident):
        return Diagnosis(instance=await self.get(ident, detail=True), problems=["api: CrashLoopBackOff"])


class FakeTokens:
    def __init__(self):
        self.items = []

    async def create(self, name, actor):
        info = TokenInfo("abcd1234", name, actor.id, "2026-12-16T10:00:00Z")
        self.items.append(info)
        return "mft_abcd1234_SECRETSECRETSECRETSECRET", info

    async def list(self):
        return list(self.items)

    async def revoke(self, tid, actor):
        self.revoked_by = actor
        self.items = [t for t in self.items if t.id != tid]


def _ev(id, action, instance=None, actor="github:rithviknishad", ok=True, minutes_ago=0, **kw):
    return AuditEvent(
        id=id,
        at=datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=minutes_ago),
        actor=actor,
        action=action,
        instance=instance,
        ok=ok,
        **kw,
    )


GONE = "mf-care-old-run-z9z9"


class FakeAudit:
    enabled = True

    def __init__(self):
        self.queries = []
        self.events = [
            _ev(1, "create", GONE, actor="token:ci runner", via="mcp", token_id="abcd1234", token_creator="github:rithviknishad",
                owner="care_fe@feat/x", minutes_ago=90, template="care",
                detail={"request": {"template": "care", "name": "old-run", "profile": "playwright"}, "profile": "playwright", "ttl": "1h"}),
            _ev(2, "extend", GONE, via="portal", minutes_ago=60, detail={"ttl": "2h", "expires_at": "2026-12-23T18:00:00Z"}),
            _ev(3, "create", None, actor="token:ci runner", via="mcp", token_creator="github:rithviknishad", ok=False, minutes_ago=50,
                message="All 16 instance slots are in use."),
            _ev(4, "destroy", GONE, actor="mayfly:reaper", via="reaper", minutes_ago=5, detail={
                "reason": "expired",
                "final": {
                    "name": "old-run", "template": "care", "profile": "playwright", "owner": "care_fe@feat/x",
                    "created_by": "token:ci runner", "created_at": "2026-12-23T10:00:00Z", "state": "ready",
                    "timeline": [{"step": "created", "title": "Namespace and DNS", "at": "2026-12-23T10:00:00Z"},
                                 {"step": "ready", "title": "Ready", "at": "2026-12-23T10:01:00Z"}],
                    "request": {"template": "care", "name": "old-run", "profile": "playwright", "env": {"backend": {"FOO": "bar"}}},
                },
            }),
            _ev(5, "reset_database", "mf-care-login-flow-k3x9", via="portal", minutes_ago=1),
        ]

    async def query(self, *, who=None, instance=None, action=None, via=None, failed=False, before=None, limit=100, oldest_first=False):
        self.queries.append(dict(who=who, instance=instance, action=action, via=via, failed=failed, before=before, limit=limit))
        out = [
            e for e in self.events
            if (not who or who in (e.actor, e.token_creator))
            and (not instance or e.instance == instance)
            and (not action or e.action == action)
            and (not via or e.via == via)
            and (not failed or not e.ok)
            and (not before or e.id < before)
        ]
        out.sort(key=lambda e: e.id, reverse=not oldest_first)
        return out[:limit]

    async def facets(self):
        return {
            "who": sorted({e.actor for e in self.events} | {e.token_creator for e in self.events if e.token_creator}),
            "action": sorted({e.action for e in self.events}),
            "via": sorted({e.via for e in self.events if e.via}),
        }


class FakeGitHub:
    configured = True

    def __init__(self):
        self.login = "rithviknishad"

    def authorize_url(self, state):
        return f"https://github.example/authorize?state={state}"

    async def login_for(self, code):
        return self.login


class FakeHub:
    @contextlib.contextmanager
    def subscribe(self):
        yield asyncio.Queue()


def make(dev_login=None):
    cfg = Config(auth=AuthConfig(github_allowlist=["rithviknishad"]))
    cfg.dev_login = dev_login
    ctx = SimpleNamespace(
        cfg=cfg,
        core=FakeCore(),
        tokens=FakeTokens(),
        github=FakeGitHub(),
        hub=FakeHub(),
        catalog=Catalog(cfg.templates_dir),
        audit=FakeAudit(),
    )
    app = Starlette(routes=web.routes(ctx), middleware=[Middleware(SessionMiddleware, secret_key="test")])
    return TestClient(app, follow_redirects=False), ctx


def csrf_of(html: str) -> str:
    m = re.search(r'"X-CSRF-Token": "([^"]+)"', html)
    assert m, "no CSRF token on the page"
    return m.group(1)


def sign_in(client) -> str:
    r = client.get("/auth/github/login?next=/instances")
    assert r.status_code == 302
    state = parse_qs(urlparse(r.headers["location"]).query)["state"][0]
    r = client.get(f"/auth/github/callback?code=c&state={state}")
    assert r.status_code == 303 and r.headers["location"] == "/instances"
    return csrf_of(client.get("/instances").text)


def test_unauthenticated_pages_redirect_to_login():
    client, _ = make()
    r = client.get("/instances?show=mine")
    assert r.status_code == 303
    assert r.headers["location"] == "/login?next=%2Finstances%3Fshow%3Dmine"
    r = client.get("/instances/rows", headers={"HX-Request": "true"})
    assert r.status_code == 401 and r.headers["hx-redirect"] == "/login"
    assert client.get("/events").status_code == 401
    page = client.get("/login")
    assert page.status_code == 200 and "Sign in with GitHub" in page.text


def test_dev_login():
    client, _ = make(dev_login="dev-person")
    assert "Continue as dev-person" in client.get("/login").text
    r = client.get("/auth/dev?next=/new")
    assert r.status_code == 303 and r.headers["location"] == "/new"
    assert client.get("/new").status_code == 200


def test_dev_login_route_is_off_without_dev_mode():
    client, _ = make()
    assert client.get("/auth/dev").status_code == 404


def test_allowlist_rejects_and_is_rechecked():
    client, ctx = make()
    ctx.github.login = "stranger"
    r = client.get("/auth/github/login")
    state = parse_qs(urlparse(r.headers["location"]).query)["state"][0]
    r = client.get(f"/auth/github/callback?code=c&state={state}")
    assert r.status_code == 303 and "error=not-allowed" in r.headers["location"] and "who=stranger" in r.headers["location"]
    assert client.get("/instances").status_code == 303
    assert "isn't on Mayfly's allowlist" in client.get(r.headers["location"]).text

    ctx.github.login = "rithviknishad"
    sign_in(client)
    ctx.cfg.auth.github_allowlist = []  # removed while signed in
    assert client.get("/instances").status_code == 303


def test_oauth_state_must_match():
    client, _ = make()
    client.get("/auth/github/login")
    r = client.get("/auth/github/callback?code=c&state=forged")
    assert r.status_code == 303 and r.headers["location"] == "/login?error=state"


def test_csrf_is_required_on_posts():
    client, ctx = make()
    token = sign_in(client)
    r = client.post("/i/mf-care-login-flow-k3x9/extend", data={"ttl": "1h"})
    assert r.status_code == 403
    r = client.post("/i/mf-care-login-flow-k3x9/extend", data={"ttl": "1h", "csrf": "wrong"})
    assert r.status_code == 403
    assert ctx.core.extended == []
    r = client.post(
        "/i/mf-care-login-flow-k3x9/extend",
        data={"ttl": "2h"},
        headers={"X-CSRF-Token": token, "HX-Request": "true"},
    )
    assert r.status_code == 200 and "Extended login-flow by 2h" in r.text
    assert r.headers["hx-trigger"] == "mayfly-changed"
    assert ctx.core.extended[0][1] == "2h" and ctx.core.extended[0][2].id == "github:rithviknishad"


def test_instances_page_renders_rows():
    client, _ = make()
    sign_in(client)
    html = client.get("/instances").text
    assert "<title>Instances · Mayfly</title>" in html
    for name in ("login-flow", "abdm-demo", "plug-try"):
        assert name in html
    assert 'class="pill failed"' in html and "api: CrashLoopBackOff" in html
    assert "step 2 of 4 · Fixtures" in html
    assert "3 live of 3 allowed" in html
    assert 'sse-connect="/events"' in html
    mine = client.get("/instances/rows?show=mine").text
    assert "abdm-demo" in mine and "login-flow" not in mine
    agents = client.get("/instances/rows?show=agents").text
    assert "login-flow" in agents and "abdm-demo" not in agents


def test_new_instance_preview():
    client, _ = make()
    token = sign_in(client)
    assert "New instance · Mayfly" in client.get("/new").text
    r = client.post(
        "/new/preview",
        data={
            "template": "care",
            "name": "Login Flow",
            "profile": "playwright",
            "ttl": "2h",
            "components-present": "1",
            "component.fixtures": "1",
            "component.backend-only": "1",
            "env.backend": "FOO=bar\n",
        },
        headers={"X-CSRF-Token": token, "HX-Request": "true"},
    )
    assert r.status_code == 200
    assert "mf-care-login-flow-<i>····</i>.rithviknishad.dev" in r.text
    assert "mayfly create care" in r.text and "--component backend-only" in r.text
    assert "--env backend.FOO=bar" in r.text
    assert "&#34;tool&#34;: &#34;create_instance&#34;" in r.text or '"tool": "create_instance"' in r.text


def test_create_redirects_to_instance_and_shows_errors():
    client, ctx = make()
    token = sign_in(client)
    form = {
        "csrf": token,
        "template": "care",
        "name": "login-flow",
        "profile": "playwright",
        "ttl": "1h",
        "components-present": "1",
        "component.fixtures": "1",
        "env.backend": "",
        "env.frontend": "",
    }
    r = client.post("/new", data=form)
    assert r.status_code == 303 and r.headers["location"] == "/i/mf-care-new-one-abcd"
    req, actor = ctx.core.created[-1]
    assert req.name == "login-flow" and req.profile == "playwright" and req.ttl == "1h"
    assert req.components == {} and req.owner is None and actor.id == "github:rithviknishad"
    assert actor.via == "portal"
    page = client.get(r.headers["location"])
    assert page.status_code == 200 and "Created login-flow" in page.text

    r = client.post("/new", data={**form, "name": "boom"})
    assert r.status_code == 400 and "All 3 instance slots are in use." in r.text

    r = client.post("/new", data={**form, "env.backend": "not a pair"})
    assert r.status_code == 400 and "KEY=value" in r.text


def test_detail_status_logs_and_gone():
    client, _ = make()
    token = sign_in(client)
    html = client.get("/i/mf-care-login-flow-k3x9").text
    assert "login-flow · Mayfly" in html and "care-doctor / Ohcn@123" in html
    assert client.get("/i/mf-care-plug-try-x81m/status").text.count("What went wrong") == 1
    assert "line two" in client.get("/i/mf-care-login-flow-k3x9/logs?component=care-backend").text
    r = client.get("/i/mf-care-nope-0000")
    assert r.status_code == 404 and "This instance is gone" in r.text
    r = client.post(
        "/i/mf-care-login-flow-k3x9/destroy",
        data={"from": "detail"},
        headers={"X-CSRF-Token": token, "HX-Request": "true"},
    )
    assert r.status_code == 204 and r.headers["hx-redirect"] == "/instances"


def test_token_is_shown_once():
    client, ctx = make()
    token = sign_in(client)
    r = client.post("/tokens", data={"csrf": token, "name": "avocado agents"})
    assert r.status_code == 200
    assert "mft_abcd1234_SECRETSECRETSECRETSECRET" in r.text
    assert "claude mcp add --transport http mayfly https://mayfly.rithviknishad.dev/mcp" in r.text
    assert r.headers["cache-control"] == "no-store"
    again = client.get("/tokens")
    assert "avocado agents" in again.text and "SECRETSECRET" not in again.text
    r = client.post("/tokens/abcd1234/revoke", data={"csrf": token})
    assert r.status_code == 303 and ctx.tokens.items == []
    assert ctx.tokens.revoked_by.id == "github:rithviknishad" and ctx.tokens.revoked_by.via == "portal"


def test_security_headers_and_static():
    client, _ = make()
    sign_in(client)
    r = client.get("/instances")
    assert "script-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    css = client.get("/static/tokens.css")
    assert css.status_code == 200 and "--accent: #0a7563" in css.text
    assert client.get("/static/vendor/htmx-2.0.4.min.js").status_code == 200


def test_logout_needs_csrf():
    client, _ = make()
    token = sign_in(client)
    assert client.post("/logout").status_code == 403
    r = client.post("/logout", data={"csrf": token})
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert client.get("/instances").status_code == 303


@pytest.mark.parametrize("nxt", ["//evil.example", "https://evil.example", "\\\\evil"])
def test_next_must_be_local(nxt):
    client, _ = make(dev_login="dev-person")
    r = client.get(f"/auth/dev?next={nxt}")
    assert r.headers["location"] == "/instances"


def test_history_needs_sign_in_and_lists_everything():
    client, ctx = make()
    assert client.get("/history").status_code == 303
    sign_in(client)
    r = client.get("/history")
    assert r.status_code == 200 and "<title>History · Mayfly</title>" in r.text
    assert 'href="/history" aria-current="page"' in r.text
    # Newest first, with who, which door, and the token's minter.
    assert r.text.index('id="ev-5"') < r.text.index('id="ev-1"')
    assert "token:ci runner" in r.text and "token minted by" in r.text and "via mcp" in r.text
    assert "All 16 instance slots are in use." in r.text  # refused requests are history too
    assert "expired" in r.text and "mayfly:reaper" in r.text
    assert "+2h, until" in r.text
    assert f'href="/i/{GONE}"' in r.text


def test_history_filters_reach_the_query():
    client, ctx = make()
    sign_in(client)
    r = client.get("/history?who=github%3Arithviknishad&action=create&failed=1")
    assert r.status_code == 200
    q = ctx.audit.queries[-1]
    assert (q["who"], q["action"], q["failed"], q["via"]) == ("github:rithviknishad", "create", True, None)
    # A person's filter includes what their tokens did.
    assert "All 16 instance slots are in use." in r.text and 'id="ev-5"' not in r.text
    assert '<option value="github:rithviknishad" selected>' in r.text
    r = client.get("/history?instance=mf-care-nothing-0000")
    assert "Nothing matches" in r.text
    client.get("/history?before=4")
    assert ctx.audit.queries[-1]["before"] == 4


def test_history_pages_older():
    from mayfly.audit import PAGE

    client, ctx = make()
    sign_in(client)
    ctx.audit.events = [_ev(i, "extend", "mf-care-a-aaaa", detail={"ttl": "1h"}) for i in range(1, PAGE + 6)]
    r = client.get("/history?action=extend")
    assert f'id="ev-{PAGE + 5}"' in r.text and 'id="ev-5"' not in r.text
    assert "Older →" in r.text and "/history?action=extend&amp;before=6" in r.text
    r = client.get("/history?action=extend&before=6")
    assert 'id="ev-5"' in r.text and "← Newest" in r.text and "Older →" not in r.text


def test_history_without_the_audit_database():
    client, ctx = make()
    sign_in(client)
    ctx.audit.enabled = False
    assert "configured here (database.host)" in client.get("/history").text


def test_gone_instance_shows_what_was_recorded():
    client, _ = make()
    sign_in(client)
    r = client.get(f"/i/{GONE}")
    assert r.status_code == 404 and "This instance is gone" in r.text
    assert "<title>old-run · Mayfly</title>" in r.text
    assert "care_fe@feat/x" in r.text and "token:ci runner" in r.text
    assert "mayfly:reaper (expired)" in r.text
    assert "Timeline when it ended" in r.text and "Namespace and DNS" in r.text
    assert "FOO: bar" in r.text  # the request it was created with
    assert "See its history" not in r.text  # no link to itself
    # Unknown ids still render the plain gone page.
    r = client.get("/i/mf-care-nope-0000")
    assert r.status_code == 404 and "This instance is gone" in r.text and "Timeline when it ended" not in r.text


def test_live_instance_page_has_its_history():
    client, _ = make()
    sign_in(client)
    html = client.get("/i/mf-care-login-flow-k3x9").text
    assert 'id="history-h"' in html and "reset_database" in html
    assert "/history?instance=mf-care-login-flow-k3x9" in html


def test_ttl_choices_follow_the_configured_limits():
    client, ctx = make()
    sign_in(client)
    form = client.get("/new").text
    assert 'value="24h"' in form and 'value="30d"' not in form  # engine default max_ttl: 24h
    detail = client.get("/i/mf-care-login-flow-k3x9").text
    assert "+24h" in detail and "+7d" not in detail
    ctx.cfg.limits.max_ttl = "30d"
    ctx.cfg.limits.max_lifetime = "30d"
    assert 'value="30d"' in client.get("/new").text
    assert "+30d" in client.get("/i/mf-care-login-flow-k3x9").text
