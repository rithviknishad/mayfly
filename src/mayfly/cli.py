"""`mayfly`: a thin CLI over the REST API, for people, scripts and CI.

    export MAYFLY_TOKEN=mft_...                 # Tokens page in the portal
    mayfly create care --name login-flow --ttl 1h --wait
    mayfly url mf-care-login-flow-k3x9          # for BASE_URL=$(...)
    mayfly reset mf-care-login-flow-k3x9
    mayfly destroy mf-care-login-flow-k3x9

MAYFLY_URL defaults to https://mayfly.rithviknishad.dev.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import UTC, datetime

import httpx
import yaml

from . import __version__

DEFAULT_URL = "https://mayfly.rithviknishad.dev"


class CliError(Exception):
    pass


class Api:
    def __init__(self, url: str, token: str | None):
        if not token:
            raise CliError("Set MAYFLY_TOKEN (create one on the portal's Tokens page).")
        self.client = httpx.Client(
            base_url=url.rstrip("/") + "/v1",
            # The user agent tells the audit log a change came from this CLI.
            headers={"Authorization": f"Bearer {token}", "User-Agent": f"mayfly-cli/{__version__}"},
            timeout=960,
        )

    def call(self, method: str, path: str, **kw):
        try:
            r = self.client.request(method, path, **kw)
        except httpx.HTTPError as e:
            raise CliError(f"Couldn't reach Mayfly: {e}")
        if r.status_code >= 400:
            try:
                body = r.json()
                msg = body.get("message", r.text)
                if body.get("hint"):
                    msg += f" {body['hint']}"
            except ValueError:
                msg = r.text
            raise CliError(msg)
        ctype = r.headers.get("content-type", "")
        return r.json() if "json" in ctype else r.text


def _kv(items: list[str], what: str) -> list[tuple[str, str]]:
    out = []
    for item in items or []:
        k, sep, v = item.partition("=")
        if not sep or not k:
            raise CliError(f"{what} needs the form key=value, got {item!r}.")
        out.append((k, v))
    return out


def _left(expires: str) -> str:
    end = datetime.fromisoformat(expires.replace("Z", "+00:00"))
    secs = int((end - datetime.now(UTC)).total_seconds())
    if secs <= 0:
        return "expired"
    h, rem = divmod(secs, 3600)
    return f"{h}h {rem // 60}m left" if h else f"{rem // 60}m left"


def _show(inst: dict) -> str:
    lines = [f"{inst['id']}  {inst['state']}" + (f" ({inst['step_title']})" if inst.get("step_title") else "")]
    if inst.get("message"):
        lines.append(f"  {inst['message']}")
    if inst.get("app_url"):
        lines.append(f"  url      {inst['app_url']}")
    lines.append(f"  owner    {inst['owner']}")
    lines.append(f"  expires  {inst['expires_at']} ({_left(inst['expires_at'])})")
    for lg in inst.get("logins") or []:
        lines.append(f"  login    {lg['username']} / {lg['password']}" + (f"  ({lg['note']})" if lg.get("note") else ""))
    if inst.get("portal_url"):
        lines.append(f"  portal   {inst['portal_url']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="mayfly", description="Throwaway app instances on Mayfly.")
    p.add_argument("--url", default=os.environ.get("MAYFLY_URL", DEFAULT_URL))
    p.add_argument("--json", action="store_true", help="print raw JSON")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("templates", help="list templates and profiles")
    ls = sub.add_parser("ls", help="list live instances")
    ls.add_argument("--owner")
    ls.add_argument("--template")

    c = sub.add_parser("create", help="create an instance")
    c.add_argument("template", nargs="?", default="care")
    c.add_argument("--name", required=True)
    c.add_argument("--profile")
    c.add_argument("--owner")
    c.add_argument("--ttl")
    c.add_argument("--component", action="append", default=[], help="switch a component on (repeatable)")
    c.add_argument("--no-component", action="append", default=[], help="switch a component off (repeatable)")
    c.add_argument("--image", action="append", default=[], help="slot=ref-or-image (repeatable)")
    c.add_argument("--env", action="append", default=[], help="group.KEY=value (repeatable)")
    c.add_argument("--patches", help="YAML file with a list of kustomize patches")
    c.add_argument("--wait", action="store_true", help="block until ready or failed")

    for name, helptext in (("get", "show an instance"), ("url", "print the app URL"), ("reset", "reset the database"), ("destroy", "delete now")):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("id")
    w = sub.add_parser("wait", help="block until ready or failed")
    w.add_argument("id")
    w.add_argument("--timeout", type=int, default=600)
    e = sub.add_parser("extend", help="push the expiry later")
    e.add_argument("id")
    e.add_argument("--ttl", default="1h")
    lg = sub.add_parser("logs", help="tail a component's logs")
    lg.add_argument("id")
    lg.add_argument("component")
    lg.add_argument("--tail", type=int, default=200)

    args = p.parse_args(argv)
    try:
        api = Api(args.url, os.environ.get("MAYFLY_TOKEN"))
        out = _run(api, args)
    except CliError as err:
        print(f"mayfly: {err}", file=sys.stderr)
        sys.exit(1)
    if out is not None:
        print(out)


def _run(api: Api, a):
    as_json = lambda d: json.dumps(d, indent=2)  # noqa: E731
    if a.cmd == "templates":
        d = api.call("GET", "/templates")
        if a.json:
            return as_json(d)
        rows = []
        for t in d["templates"]:
            rows.append(f"{t['name']}: {t['description']}")
            for n, prof in t["profiles"].items():
                mark = "*" if n == t.get("default_profile") else " "
                rows.append(f"  {mark} {n}: {prof['title']}")
        return "\n".join(rows)
    if a.cmd == "ls":
        params = {k: v for k, v in (("owner", a.owner), ("template", a.template)) if v}
        d = api.call("GET", "/instances", params=params)
        if a.json:
            return as_json(d)
        if not d["instances"]:
            return "No live instances."
        return "\n".join(f"{i['id']:<44} {i['state']:<13} {_left(i['expires_at']):<12} {i['owner']}" for i in d["instances"])
    if a.cmd == "create":
        body: dict = {"template": a.template, "name": a.name}
        for k in ("profile", "owner", "ttl"):
            if getattr(a, k):
                body[k] = getattr(a, k)
        comps = {c: True for c in a.component}
        comps.update({c: False for c in a.no_component})
        if comps:
            body["components"] = comps
        if a.image:
            body["images"] = dict(_kv(a.image, "--image"))
        env: dict[str, dict[str, str]] = {}
        for key, value in _kv(a.env, "--env"):
            group, dot, var = key.partition(".")
            if not dot:
                raise CliError("--env needs group.KEY=value, e.g. backend.DJANGO_DEBUG=true.")
            env.setdefault(group, {})[var] = value
        if env:
            body["env"] = env
        if a.patches:
            with open(a.patches) as f:
                body["patches"] = yaml.safe_load(f) or []
        inst = api.call("POST", "/instances", json=body)
        if a.wait:
            d = api.call("POST", f"/instances/{inst['id']}/wait", params={"timeout": 900})
            return as_json(d) if a.json else _diag(d)
        return as_json(inst) if a.json else _show(inst)
    if a.cmd == "get":
        inst = api.call("GET", f"/instances/{a.id}", params={"detail": "1"})
        return as_json(inst) if a.json else _show(inst)
    if a.cmd == "url":
        return api.call("GET", f"/instances/{a.id}")["app_url"]
    if a.cmd == "wait":
        d = api.call("POST", f"/instances/{a.id}/wait", params={"timeout": a.timeout})
        out = as_json(d) if a.json else _diag(d)
        if d["instance"]["state"] != "ready":
            print(out)
            raise CliError(f"{a.id} is {d['instance']['state']}.")
        return out
    if a.cmd == "extend":
        inst = api.call("POST", f"/instances/{a.id}/extend", json={"ttl": a.ttl})
        return as_json(inst) if a.json else _show(inst)
    if a.cmd == "reset":
        inst = api.call("POST", f"/instances/{a.id}/reset")
        return as_json(inst) if a.json else f"Reset {a.id}."
    if a.cmd == "logs":
        return api.call("GET", f"/instances/{a.id}/logs", params={"component": a.component, "tail": a.tail})
    if a.cmd == "destroy":
        inst = api.call("DELETE", f"/instances/{a.id}")
        return as_json(inst) if a.json else f"Destroying {a.id}."
    raise CliError(f"unknown command {a.cmd}")


def _diag(d: dict) -> str:
    out = [_show(d["instance"])]
    for prob in d.get("problems") or []:
        out.append(f"  problem  {prob}")
    for ev in d.get("events") or []:
        out.append(f"  event    {ev}")
    for comp, text in (d.get("logs") or {}).items():
        out.append(f"  --- {comp} (last lines)\n" + "\n".join("    " + ln for ln in text.strip().splitlines()[-20:]))
    return "\n".join(out)


if __name__ == "__main__":
    main()
