"""Unit tests for the pieces that don't need a cluster."""

from __future__ import annotations

import base64
import json
from datetime import timedelta

import httpx
import pytest
import yaml

from mayfly import LABEL_INSTANCE, durations, hosts, images, secretgen
from mayfly.config import Config, DnsConfig, HostsConfig
from mayfly.dns import Cloudflare, FenceError
from mayfly.errors import Conflict, InvalidSpec
from mayfly.render import Identity, police, render, substitute
from mayfly.templates import Catalog, SecretSpec

CFG = Config()
CAT = Catalog(CFG.templates_dir)
DIGEST = "sha256:" + "a" * 64


# --- durations -------------------------------------------------------------------


def test_durations():
    assert durations.parse("2h") == timedelta(hours=2)
    assert durations.parse("1h30m") == timedelta(minutes=90)
    assert durations.parse("1d") == timedelta(days=1)
    assert durations.fmt(timedelta(minutes=102)) == "1h 42m"
    assert durations.canonical(timedelta(hours=2)) == "2h"
    for bad in ("", "2x", "h", "0m", "1h 2"):
        with pytest.raises(ValueError):
            durations.parse(bad)


# --- hosts -----------------------------------------------------------------------


def test_ids_are_dns_labels():
    i = hosts.make_id(CFG.hosts, "care", "Login Flow!", suffix="k3x9")
    assert i == "mf-care-login-flow-k3x9"
    long = hosts.make_id(CFG.hosts, "care", "x" * 200, suffix="k3x9")
    assert len(long) <= hosts.MAX_ID and long.endswith("-k3x9")
    with pytest.raises(InvalidSpec):
        hosts.make_id(CFG.hosts, "care", "!!!")


def test_flat_strategy_and_fence():
    s = hosts.strategy(CFG.hosts)
    hs = s.hosts("mf-care-login-k3x9", ["app", "api"])
    assert hs == {"app": "mf-care-login-k3x9.rithviknishad.dev", "api": "mf-care-login-k3x9--api.rithviknishad.dev"}
    assert all(s.owns(h) for h in hs.values())
    for real in ("care.rithviknishad.dev", "photos.rithviknishad.dev", "mf-x.example.com", "a.mf-x.rithviknishad.dev", "rithviknishad.dev"):
        assert not s.owns(real), real


def test_nested_strategy():
    s = hosts.strategy(HostsConfig(strategy="nested"))
    hs = s.hosts("mf-care-login-k3x9", ["app"])
    assert hs == {"app": "login-k3x9.care.mf.rithviknishad.dev"}
    assert s.owns(hs["app"])
    assert not s.owns("care.rithviknishad.dev")


# --- images ----------------------------------------------------------------------


def test_image_normalise_and_allowlist():
    assert images.normalize("postgres:17-alpine") == "docker.io/library/postgres:17-alpine"
    assert images.normalize("traefik/whoami:v1") == "docker.io/traefik/whoami:v1"
    assert images.split("ghcr.io/ohcnetwork/care:latest") == ("ghcr.io", "ohcnetwork/care", "latest", None)
    al = CFG.image_allowlist
    assert images.allowed("postgres:17-alpine", al)
    assert images.allowed(f"ghcr.io/ohcnetwork/care@{DIGEST}", al)
    assert not images.allowed("docker.io/library/postgresevil:1", al)
    assert not images.allowed("ghcr.io/evil/care:latest", al)
    assert not images.allowed("alpine:3", al)


def test_image_choice():
    slot = CAT.get("care").images["frontend"]
    assert images.choose("frontend", slot, None) == slot.default
    assert images.choose("frontend", slot, "develop") == "ghcr.io/rithviknishad/mayfly-care-fe:develop"
    assert images.choose("frontend", slot, "feat/x") == "ghcr.io/rithviknishad/mayfly-care-fe:feat-x"
    backend = CAT.get("care").images["backend"]
    with pytest.raises(InvalidSpec):
        images.choose("backend", backend, "feat/x")
    assert images.choose("backend", backend, "ghcr.io/ohcnetwork/care:latest") == "ghcr.io/ohcnetwork/care:latest"


# --- rendering ---------------------------------------------------------------------


def _ident():
    i = "mf-care-test-abcd"
    return Identity(i, i, {"app": f"{i}.rithviknishad.dev"})


def _render(profile="playwright", env=None, patches=None, comps=None):
    tpl = CAT.get("care")
    p = tpl.profile(profile)
    pinned = {"backend": ("ghcr.io/ohcnetwork/care", DIGEST)}
    components = comps if comps is not None else p.components
    if "backend-only" not in components:
        pinned["frontend"] = ("ghcr.io/rithviknishad/mayfly-care-fe", DIGEST)
    merged = {g: dict(v) for g, v in p.env.items()}
    for g, v in (env or {}).items():
        merged.setdefault(g, {}).update(v)
    return render(CFG, tpl, _ident(), components, pinned, merged, patches or [])


def test_care_playwright_render():
    r = _render()
    kinds = {(o["kind"], o["metadata"]["name"].rsplit("-", 1)[0] if o["kind"] == "ConfigMap" else o["metadata"]["name"]) for o in r.objects}
    assert ("Deployment", "care-fe") in kinds and ("Ingress", "care") in kinds
    assert set(r.steps) == {"migrate", "seed"}
    assert set(r.actions) == set()
    assert not any(o["kind"] == "Deployment" and o["metadata"]["name"] == "postgres" for o in r.objects)
    ing = next(o for o in r.objects if o["kind"] == "Ingress")
    assert ing["spec"]["rules"][0]["host"] == "mf-care-test-abcd.rithviknishad.dev"
    cm = next(o for o in r.objects if o["kind"] == "ConfigMap" and o["metadata"]["name"].startswith("care-backend-env"))
    assert cm["data"]["CURRENT_DOMAIN"] == "https://mf-care-test-abcd.rithviknishad.dev"
    assert cm["data"]["DISABLE_RATELIMIT"] == "true"
    for o in r.objects + list(r.steps.values()):
        assert o["metadata"]["namespace"] == "mf-care-test-abcd"
        assert o["metadata"]["labels"][LABEL_INSTANCE] == "mf-care-test-abcd"
        if o["kind"] in ("Deployment", "Job"):
            pod = o["spec"]["template"]["spec"]
            assert pod["automountServiceAccountToken"] is False
            assert pod["priorityClassName"] == "mayfly-low"
            for c in pod["containers"]:
                assert "@sha256:" in c["image"] or c["image"].startswith(("postgres:", "redis:"))
    # The seed and backend Jobs see the hashed ConfigMap name, and golden
    # steps write to the build database.
    seed = r.steps["seed"]["spec"]["template"]["spec"]["containers"][0]
    assert seed["envFrom"][0]["configMapRef"]["name"] == cm["metadata"]["name"]
    assert seed["env"][0]["valueFrom"]["secretKeyRef"] == {"name": "care-db", "key": "BUILD_DATABASE_URL"}


def test_backend_only_routes_everything_to_api():
    r = _render("playwright-backend")
    names = {o["metadata"]["name"] for o in r.objects if o["kind"] == "Deployment"}
    assert "care-fe" not in names
    ing = next(o for o in r.objects if o["kind"] == "Ingress")
    paths = ing["spec"]["rules"][0]["http"]["paths"]
    assert [p["backend"]["service"]["name"] for p in paths] == ["care-backend"]


def test_env_override_and_variables():
    r = _render(env={"backend": {"GUNICORN_WORKERS": "4", "PASSKEY_RP_ID": "{{host}}"}})
    cm = next(o for o in r.objects if o["kind"] == "ConfigMap" and o["metadata"]["name"].startswith("care-backend-env"))
    assert cm["data"]["GUNICORN_WORKERS"] == "4"
    assert cm["data"]["PASSKEY_RP_ID"] == "mf-care-test-abcd.rithviknishad.dev"
    with pytest.raises(InvalidSpec):
        _render(env={"nope": {"A": "1"}})
    with pytest.raises(InvalidSpec):
        _render(env={"backend": {"BAD-NAME": "1"}})
    with pytest.raises(InvalidSpec, match="Unknown template variable"):
        substitute("x: {{secret}}", {"host": "h"})


def test_patches_are_limited():
    ok = {"target": {"kind": "Deployment", "name": "care-backend"}, "patch": "- op: replace\n  path: /spec/replicas\n  value: 2"}
    r = _render(patches=[ok])
    dep = next(o for o in r.objects if o["kind"] == "Deployment" and o["metadata"]["name"] == "care-backend")
    assert dep["spec"]["replicas"] == 2
    with pytest.raises(InvalidSpec):
        _render(patches=[{"target": {"kind": "NetworkPolicy"}, "patch": "[]"}])
    hostile = {
        "target": {"kind": "Deployment", "name": "care-backend"},
        "patch": "- op: add\n  path: /spec/template/spec/volumes\n  value: [{name: h, hostPath: {path: /}}]",
    }
    with pytest.raises(InvalidSpec, match="hostPath"):
        _render(patches=[hostile])
    evil_image = {
        "target": {"kind": "Deployment", "name": "redis"},
        "patch": "- op: replace\n  path: /spec/template/spec/containers/0/image\n  value: evil/miner:1",
    }
    with pytest.raises(InvalidSpec, match="allowlist"):
        _render(patches=[evil_image])


def test_policy_rejects_platform_kinds_and_foreign_hosts():
    ident = _ident()
    with pytest.raises(InvalidSpec):
        police(CFG, ident, {"kind": "NetworkPolicy", "metadata": {"name": "x"}})
    with pytest.raises(InvalidSpec):
        police(CFG, ident, {"kind": "Secret", "metadata": {"name": "x"}})
    with pytest.raises(InvalidSpec):
        police(CFG, ident, {"kind": "Ingress", "metadata": {"name": "x"}, "spec": {"rules": [{"host": "care.rithviknishad.dev"}]}})
    with pytest.raises(InvalidSpec):
        police(CFG, ident, {"kind": "Service", "metadata": {"name": "x"}, "spec": {"type": "NodePort"}})
    ing = {"kind": "Ingress", "metadata": {"name": "x", "annotations": {"gethomepage.dev/enabled": "true"}}, "spec": {"rules": [{"host": ident.host}], "tls": [{}]}}
    police(CFG, ident, ing)
    assert "gethomepage.dev/enabled" not in ing["metadata"]["annotations"] and "tls" not in ing["spec"]


def test_hello_template_renders():
    tpl = CAT.get("hello")
    i = "mf-hello-x-abcd"
    r = render(CFG, tpl, Identity(i, i, {"app": f"{i}.rithviknishad.dev"}), ["slow-start"], {"app": ("docker.io/traefik/whoami", DIGEST)}, {}, [])
    assert set(r.steps) == {"warmup"} and set(r.actions) == {"touch"}


# --- secrets ---------------------------------------------------------------------


def test_secret_generation():
    spec = CAT.get("care").secrets[0]
    out = secretgen.generate(spec)
    assert set(out) == {"DJANGO_SECRET_KEY", "JWKS_BASE64"}  # the database Secret is Mayfly's own
    derived = secretgen.generate(SecretSpec(name="x", generate={"P": {"random": "hex", "length": 4}}, derive={"URL": "pg://u:${P}@h/d"}))
    assert derived["URL"] == f"pg://u:{derived['P']}@h/d"
    jwks = json.loads(base64.b64decode(out["JWKS_BASE64"]))
    key = jwks["keys"][0]
    assert key["kty"] == "RSA" and key["alg"] == "RS256" and {"n", "e", "d", "p", "q"} <= set(key)
    assert len(out["DJANGO_SECRET_KEY"]) == 96
    assert secretgen.generate(SecretSpec(name="x", generate={"T": {"random": "urlsafe", "length": 8}}))["T"]


# --- DNS fence ---------------------------------------------------------------------


class FakeCloudflare:
    def __init__(self):
        self.records: dict[str, dict] = {}
        self.calls: list[tuple[str, str]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append((request.method, request.url.path))
        path = request.url.path.split("/dns_records", 1)[1] if "/dns_records" in request.url.path else ""
        if request.method == "GET" and path == "":
            name = request.url.params.get("name")
            pref = request.url.params.get("comment.startswith")
            res = [r for r in self.records.values() if (not name or r["name"] == name) and (not pref or (r.get("comment") or "").startswith(pref))]
            return httpx.Response(200, json={"success": True, "result": res, "result_info": {"total_pages": 1}})
        if request.method == "POST":
            body = json.loads(request.content)
            rid = f"r{len(self.records) + 1}"
            self.records[rid] = {"id": rid, **body}
            return httpx.Response(200, json={"success": True, "result": self.records[rid]})
        rid = path.strip("/")
        if request.method == "GET":
            if rid in self.records:
                return httpx.Response(200, json={"success": True, "result": self.records[rid]})
            return httpx.Response(404, json={"success": False, "errors": [{"message": "not found"}]})
        if request.method == "DELETE":
            self.records.pop(rid, None)
            return httpx.Response(200, json={"success": True, "result": {"id": rid}})
        return httpx.Response(400)


def _cf(fake):
    cfg = DnsConfig(provider="cloudflare", zone_id="z", target="t.cfargotunnel.com")
    client = httpx.AsyncClient(base_url="https://api.test/zones/z", transport=httpx.MockTransport(fake.handler))
    return Cloudflare(cfg, hosts.strategy(HostsConfig()), "token", client=client)


async def test_dns_create_reuse_delete():
    fake = FakeCloudflare()
    cf = _cf(fake)
    host = "mf-care-a-abcd.rithviknishad.dev"
    rid = await cf.ensure(host, "mf-care-a-abcd")
    rec = fake.records[rid]
    assert rec["type"] == "CNAME" and rec["proxied"] is True and rec["comment"] == "mayfly:mf-care-a-abcd"
    assert await cf.ensure(host, "mf-care-a-abcd") == rid  # retry reuses
    assert [r.name for r in await cf.owned()] == [host]
    await cf.delete(rid, host, "mf-care-a-abcd")
    assert fake.records == {}


async def test_dns_fence_refuses_real_hosts():
    fake = FakeCloudflare()
    fake.records["real"] = {"id": "real", "name": "care.rithviknishad.dev", "type": "CNAME", "comment": ""}
    fake.records["sneaky"] = {"id": "sneaky", "name": "mf-x-y-abcd.rithviknishad.dev", "type": "CNAME", "comment": "hand-made"}
    cf = _cf(fake)
    with pytest.raises(FenceError):
        await cf.ensure("care.rithviknishad.dev", "mf-x")
    with pytest.raises(FenceError):
        await cf.delete("real", "care.rithviknishad.dev", "mf-x")
    # Right-looking name, but not Mayfly's comment: refuse both reuse and delete.
    with pytest.raises(Conflict):
        await cf.ensure("mf-x-y-abcd.rithviknishad.dev", "mf-x-y-abcd")
    with pytest.raises(FenceError):
        await cf.delete("sneaky", "mf-x-y-abcd.rithviknishad.dev", "mf-x-y-abcd")
    # A stale id that now points at a real record is refused, not followed.
    with pytest.raises(FenceError):
        await cf.delete("real", "mf-x-y-abcd.rithviknishad.dev", "mf-x-y-abcd")
    assert set(fake.records) == {"real", "sneaky"}
    assert await cf.owned() == []


def test_config_loads(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump({"limits": {"max_instances": 5}, "auth": {"github_allowlist": ["rithviknishad"]}}))
    cfg = Config.load(p)
    assert cfg.limits.max_instances == 5 and cfg.auth.github_allowlist == ["rithviknishad"]
    assert "set=" in repr(cfg.secrets)


def test_placeholder_secrets_count_as_unset(monkeypatch):
    from mayfly.config import Secrets
    from mayfly.dns import Unconfigured, provider

    monkeypatch.setenv("CLOUDFLARE_DNS_TOKEN", "<cloudflare api token>")
    monkeypatch.setenv("GITHUB_CLIENT_ID", "<client id>")
    monkeypatch.setenv("MAYFLY_BOOTSTRAP_TOKEN", "real-value")
    s = Secrets.from_env()
    assert s.cloudflare_dns_token is None and s.github_client_id is None and s.bootstrap_token == "real-value"
    p = provider(DnsConfig(provider="cloudflare", target="t"), hosts.strategy(HostsConfig()), s.cloudflare_dns_token)
    assert isinstance(p, Unconfigured)


async def test_unconfigured_dns_explains_itself():
    from mayfly.dns import Unconfigured
    from mayfly.errors import Unavailable

    p = Unconfigured(DnsConfig(provider="cloudflare"), hosts.strategy(HostsConfig()))
    with pytest.raises(Unavailable, match="DNS isn't configured"):
        await p.ensure("mf-care-a-abcd.rithviknishad.dev", "mf-care-a-abcd")
    await p.delete(None, "mf-care-a-abcd.rithviknishad.dev", "mf-care-a-abcd")  # nothing to delete
    assert await p.owned() == []


# --- golden keys -----------------------------------------------------------------


def _key(profile, digest=DIGEST, host="mf-care-a-abcd"):
    from mayfly.core import golden_key

    tpl = CAT.get("care")
    p = tpl.profile(profile)
    pinned = {"backend": ("ghcr.io/ohcnetwork/care", digest)}
    if "backend-only" not in p.components:
        pinned["frontend"] = ("ghcr.io/rithviknishad/mayfly-care-fe", DIGEST)
    env = {g: dict(v) for g, v in p.env.items()}
    r = render(CFG, tpl, Identity(host, host, {"app": f"{host}.rithviknishad.dev"}), p.components, pinned, env, [])
    return golden_key(tpl, r, pinned, p.components, env)[0]


def test_golden_key_is_shared_where_the_data_is_the_same():
    base = _key("playwright")
    assert _key("playwright", host="mf-care-other-wxyz") == base  # instance-independent
    assert _key("playwright-backend") == base  # differs only in request-time settings
    assert _key("demo") != base  # different fixture-time settings
    assert _key("empty") != base  # no fixtures
    assert _key("playwright", digest="sha256:" + "b" * 64) != base  # new backend image


def test_golden_and_instance_names():
    from mayfly import pg

    assert pg.instance_name("mf-care-login-flow-k3x9") == "mf_care_login_flow_k3x9"
    g = pg.golden_name("care", "0123456789abcdef")
    assert g == "golden_care_0123456789ab"
    b = pg.build_name(g)
    assert pg._droppable(g) and pg._droppable(b) and pg._droppable("mf_care_x_k3x9") and pg._droppable("mf_care_x_k3x9_n")
    for real in ("postgres", "template0", "template1", "care", "golden", "golden_care", "mf-care-x"):
        assert not pg._droppable(real), real
    with pytest.raises(ValueError):
        pg.instance_name("care")


def test_ident_of_round_trips():
    from mayfly import pg

    ident = "mf-care-login-flow-k3x9"
    for name in (pg.instance_name(ident), pg.instance_name(ident) + "_n", pg.build_role_name(ident)):
        assert pg.ident_of(name) == ident


async def test_logs_show_every_container_including_failed_init():
    """A Job whose init container failed: the main container never started,
    so its logs alone say nothing. get_logs must show the init container."""
    from types import SimpleNamespace as NS

    from lightkube import ApiError  # noqa: F401  (imported by core)

    from mayfly.core import Mayfly
    from mayfly.dns import NoDns

    pod = NS(
        metadata=NS(name="reset-1-abc", creationTimestamp=None, labels={"job-name": "reset-1"}),
        spec=NS(initContainers=[NS(name="restore")], containers=[NS(name="flush-redis")]),
        status=NS(
            initContainerStatuses=[NS(name="restore", state=NS(waiting=None))],
            containerStatuses=[NS(name="flush-redis", state=NS(waiting=NS(reason="PodInitializing")))],
        ),
    )

    class Kube:
        async def namespace(self, name):
            return NS(metadata=NS(name=name, labels={}, annotations={}, creationTimestamp=None), status=None)

        async def deployments(self, ns):
            return []

        async def pods(self, ns, labels=None):
            return [pod]

        async def jobs(self, ns):
            return []

        async def logs(self, ns, pod_name, container=None, tail=200):
            assert container == "restore", container
            return "psql: error: connection refused\n"

    core = Mayfly(CFG, Kube(), NoDns(CFG.dns, hosts.strategy(CFG.hosts)), CAT)
    out = await core.logs("mf-care-x-abcd", "reset-1")
    assert "== restore ==" in out and "connection refused" in out
    assert "== flush-redis ==\n(not started)" in out


async def test_wait_step_is_never_done_by_absence():
    """The race behind instances reported ready in 5 seconds: before create
    has applied its Deployments, the wait step must not count as done."""
    from datetime import UTC, datetime
    from types import SimpleNamespace as NS

    from mayfly.core import Mayfly
    from mayfly.dns import NoDns

    rendered = yaml.safe_dump_all(
        [
            {"kind": "Deployment", "metadata": {"name": "care-backend"}},
            {"kind": "Deployment", "metadata": {"name": "care-celery"}},
        ]
    )
    state = {"deps": []}

    def dep(name):
        return NS(metadata=NS(name=name), spec=NS(replicas=1), status=NS(availableReplicas=1, updatedReplicas=1))

    class Kube:
        async def configmap(self, ns, name):
            return NS(data={"rendered.yaml": rendered, "kustomization.yaml": ""})

        async def deployments(self, ns):
            return state["deps"]

        async def pods(self, ns, labels=None):
            return []

    core = Mayfly(CFG, Kube(), NoDns(CFG.dns, hosts.strategy(CFG.hosts)), CAT)
    started = datetime.now(UTC)
    wait = ["care-backend", "care-celery", "care-fe"]  # care-fe isn't rendered (backend-only)
    assert await core._wait_step("mf-care-x-abcd", wait, started) == (False, None)
    state["deps"] = [dep("care-backend")]
    assert await core._wait_step("mf-care-x-abcd", wait, started) == (False, None)
    state["deps"] = [dep("care-backend"), dep("care-celery")]
    assert await core._wait_step("mf-care-x-abcd", wait, started) == (True, None)


# --- audit log ---------------------------------------------------------------------


def _audit_core(recorder, namespaces, deleted=None, **limits):
    """A core over a fake cluster holding `namespaces` (name -> annotations)."""
    from types import SimpleNamespace as NS

    from mayfly import LABEL_MANAGED, LABEL_TEMPLATE
    from mayfly.core import Mayfly
    from mayfly.dns import NoDns

    cfg = Config.model_validate({"limits": limits}) if limits else CFG

    def ns(name):
        return NS(
            metadata=NS(
                name=name,
                labels={LABEL_MANAGED: "true", LABEL_TEMPLATE: "care"},
                annotations=namespaces[name],
                creationTimestamp=None,
            ),
            status=None,
        )

    class Kube:
        async def managed_namespaces(self):
            return [ns(n) for n in namespaces]

        async def namespace(self, name):
            return ns(name) if name in namespaces else None

        async def annotate_namespace(self, name, ann):
            namespaces[name].update({k: v for k, v in ann.items() if v is not None})

        async def configmap(self, ns_, name):
            return NS(data={"request.json": json.dumps({"template": "care", "name": "x", "env": {"backend": {"FOO": "bar"}}})})

        async def delete_namespace(self, name):
            (deleted if deleted is not None else []).append(name)

    return Mayfly(cfg, Kube(), NoDns(cfg.dns, hosts.strategy(cfg.hosts)), CAT, audit=recorder)


def _ann(owner="care_fe@feat/x", expires="2099-01-01T00:00:00Z", created="2026-12-23T10:00:00Z"):
    from mayfly import ANN

    return {
        f"{ANN}/owner": owner,
        f"{ANN}/created-by": "token:ci runner",
        f"{ANN}/created-at": created,
        f"{ANN}/expires-at": expires,
        f"{ANN}/state": "ready",
        f"{ANN}/name": "x",
        f"{ANN}/timeline": json.dumps([{"step": "created", "title": "Namespace and DNS", "at": created}]),
    }


async def test_refused_create_is_recorded_with_the_request(recorder):
    from mayfly.errors import LimitReached
    from mayfly.models import Actor, CreateRequest

    core = _audit_core(recorder, {"mf-hello-a-aaaa": _ann(owner="github:rithviknishad")}, max_per_owner=1)
    agent = Actor(kind="token", name="ci runner", via="mcp", token_id="abcd1234", token_creator="github:rithviknishad")
    with pytest.raises(LimitReached):
        await core.create(CreateRequest(template="hello", name="b", owner="github:rithviknishad", ttl="1h"), agent)
    (ev,) = recorder.events
    assert (ev.action, ev.actor, ev.via, ev.ok) == ("create", "token:ci runner", "mcp", False)
    assert ev.token_creator == "github:rithviknishad" and ev.token_id == "abcd1234"
    assert ev.owner == "github:rithviknishad" and ev.template == "hello"
    assert "per-owner maximum" in ev.message
    assert ev.detail["request"] == {"template": "hello", "name": "b", "owner": "github:rithviknishad", "ttl": "1h"}
    assert "seconds" in ev.detail


async def test_extend_is_recorded_and_bad_input_too(recorder):
    from mayfly.models import Actor

    core = _audit_core(recorder, {"mf-care-x-abcd": _ann(expires="2099-01-01T00:00:00Z", created="2098-12-31T23:00:00Z")})
    me = Actor(kind="github", name="rithviknishad", via="portal")
    await core.extend("mf-care-x-abcd", "2h", me)
    with pytest.raises(InvalidSpec):
        await core.extend("mf-care-x-abcd", "5y", me)
    ok, bad = recorder.events
    assert (ok.action, ok.instance, ok.owner, ok.ok) == ("extend", "mf-care-x-abcd", "care_fe@feat/x", True)
    assert ok.detail["expires_at_before"] == "2099-01-01T00:00:00Z" and ok.detail["expires_at"] == "2099-01-01T02:00:00Z"
    assert bad.ok is False and bad.detail["ttl"] == "5y"


async def test_reaper_destroy_keeps_the_last_state(recorder):
    deleted = []
    core = _audit_core(recorder, {"mf-care-x-abcd": _ann(expires="2020-01-01T00:00:00Z", created="2019-12-31T23:00:00Z")}, deleted)
    report = await core.reap()
    assert report["reaped"] == ["mf-care-x-abcd"] and deleted == ["mf-care-x-abcd"]
    (ev,) = recorder.events
    assert (ev.action, ev.actor, ev.via, ev.ok) == ("destroy", "mayfly:reaper", "reaper", True)
    assert ev.detail["reason"] == "expired"
    final = ev.detail["final"]
    assert final["owner"] == "care_fe@feat/x" and final["created_by"] == "token:ci runner"
    assert final["timeline"][0]["title"] == "Namespace and DNS"
    assert final["request"]["env"] == {"backend": {"FOO": "bar"}}  # survives the namespace


async def test_destroying_what_isnt_there_is_recorded(recorder):
    from mayfly.errors import NotFound
    from mayfly.models import Actor

    core = _audit_core(recorder, {})
    with pytest.raises(NotFound):
        await core.destroy("mf-care-gone-0000", Actor(kind="token", name="bootstrap", via="api"))
    (ev,) = recorder.events
    assert (ev.action, ev.instance, ev.ok, ev.via) == ("destroy", "mf-care-gone-0000", False, "api")


# --- profiles with images and plug configs ------------------------------------------


def test_passkeys_profile_pins_variant_images_and_plug_configs():
    import json

    tpl = CAT.get("care")
    p = tpl.profile("passkeys")
    assert p.images == {
        "backend": "ghcr.io/rithviknishad/mayfly-care:variant-passkeys",
        "frontend": "ghcr.io/rithviknishad/mayfly-care-fe:variant-passkeys",
    }
    assert tpl.summary()["profiles"]["passkeys"]["images"] == p.images
    r = _render("passkeys")
    cm = next(o for o in r.objects if o["kind"] == "ConfigMap" and o["metadata"]["name"].startswith("care-backend-env"))
    assert cm["data"]["PASSKEY_RP_ID"] == "mf-care-test-abcd.rithviknishad.dev"
    assert cm["data"]["PASSKEY_ALLOWED_ORIGINS"] == "https://mf-care-test-abcd.rithviknishad.dev"
    plugs = json.loads(cm["data"]["MAYFLY_PLUG_CONFIGS"])
    assert plugs[0]["slug"] == "care_passkeys_fe" and plugs[0]["meta"]["url"].startswith("/")  # relative: goldens are shared
    migrate = r.steps["migrate"]["spec"]["template"]["spec"]["containers"][0]["command"][-1]
    assert "MAYFLY_PLUG_CONFIGS" in migrate and "PlugConfig.objects.update_or_create" in migrate


def test_passkeys_golden_is_shared_across_hosts():
    base = _key("passkeys")
    assert _key("passkeys", host="mf-care-other-wxyz") == base  # {{host}} counts before substitution
    assert base != _key("demo")  # the plug config is in the data


def test_profile_images_must_name_real_slots(tmp_path):
    import shutil

    from mayfly.templates import load_template

    src = CAT.get("care").dir
    dst = tmp_path / "care"
    shutil.copytree(src, dst)
    (dst / "profiles" / "bad.yaml").write_text("images: {nope: ghcr.io/ohcnetwork/care:latest}\n")
    with pytest.raises(ValueError, match="unknown image slots"):
        load_template(dst)
