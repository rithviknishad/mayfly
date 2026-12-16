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
    assert set(r.steps) == {"migrate", "seed", "snapshot"}
    assert set(r.actions) == {"reset_database"}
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
    # The seed and backend Jobs see the hashed ConfigMap name.
    seed = r.steps["seed"]["spec"]["template"]["spec"]["containers"][0]
    assert seed["envFrom"][0]["configMapRef"]["name"] == cm["metadata"]["name"]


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
    assert out["DATABASE_URL"] == f"postgres://care:{out['POSTGRES_PASSWORD']}@postgres:5432/care"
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
