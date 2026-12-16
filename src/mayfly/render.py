"""Spec -> per-instance kustomize overlay -> checked Kubernetes objects.

The overlay layers, lowest first: template base, components, profile env,
caller env, caller patches. After `kustomize build`, template variables are
substituted and every object goes through the policy pass, which is where the
platform rules live (namespace, image allowlist, pod hardening, priority).
"""

from __future__ import annotations

import copy
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import LABEL_ACTION, LABEL_INSTANCE, LABEL_STEP, images
from .config import Config
from .errors import InvalidSpec
from .templates import Template

ALLOWED_KINDS = {
    "Deployment",
    "StatefulSet",
    "Service",
    "ConfigMap",
    "Ingress",
    "Job",
    "PersistentVolumeClaim",
    "ServiceAccount",
}
_VAR = re.compile(r"\{\{\s*([a-zA-Z0-9_.]+)\s*\}\}")


@dataclass
class Identity:
    id: str
    namespace: str
    hosts: dict[str, str]  # host name -> fqdn
    scheme: str = "https"

    @property
    def host(self) -> str:
        return next(iter(self.hosts.values()))

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.host}"

    def variables(self, zone: str) -> dict[str, str]:
        v = {"id": self.id, "namespace": self.namespace, "host": self.host, "origin": self.origin, "zone": zone}
        for n, h in self.hosts.items():
            v[f"hosts.{n}"] = h
            v[f"origins.{n}"] = f"{self.scheme}://{h}"
        return v


@dataclass
class Rendered:
    kustomization: str
    objects: list[dict] = field(default_factory=list)  # applied at create
    steps: dict[str, dict] = field(default_factory=dict)  # step name -> Job
    actions: dict[str, dict] = field(default_factory=dict)  # action name -> Job

    def to_yaml(self) -> str:
        docs = self.objects + list(self.steps.values()) + list(self.actions.values())
        return yaml.safe_dump_all(docs, sort_keys=False)

    @classmethod
    def from_yaml(cls, text: str, kustomization: str = "") -> "Rendered":
        r = cls(kustomization=kustomization)
        for d in yaml.safe_load_all(text):
            if not d:
                continue
            labels = d.get("metadata", {}).get("labels", {})
            if d.get("kind") == "Job" and LABEL_STEP in labels:
                r.steps[labels[LABEL_STEP]] = d
            elif d.get("kind") == "Job" and LABEL_ACTION in labels:
                r.actions[labels[LABEL_ACTION]] = d
            else:
                r.objects.append(d)
        return r


def substitute(text: str, variables: dict[str, str]) -> str:
    def rep(m: re.Match) -> str:
        key = m.group(1)
        if key not in variables:
            raise InvalidSpec(
                f"Unknown template variable {{{{{key}}}}}.",
                hint="Available: " + ", ".join("{{%s}}" % k for k in sorted(variables)),
            )
        return variables[key]

    return _VAR.sub(rep, text)


def build_kustomization(
    tpl: Template,
    ident: Identity,
    components: list[str],
    pinned: dict[str, tuple[str, str]],
    env: dict[str, dict[str, str]],
    patches: list[dict],
) -> dict:
    # Paths are relative: kustomize refuses absolute roots, so the build
    # copies the template next to the overlay (see kustomize_build).
    k: dict = {
        "apiVersion": "kustomize.config.k8s.io/v1beta1",
        "kind": "Kustomization",
        "namespace": ident.namespace,
        "resources": ["../template/base"],
    }
    if components:
        for c in components:
            if not (tpl.component_path(c) / "kustomization.yaml").exists():
                raise InvalidSpec(f"Template {tpl.name!r} has no component {c!r}.")
        k["components"] = [f"../template/components/{c}" for c in components]
    if pinned:
        k["images"] = [
            {"name": tpl.images[slot].name, "newName": name, "digest": digest}
            for slot, (name, digest) in sorted(pinned.items())
        ]
    gens = []
    for group, values in sorted(env.items()):
        if not values:
            continue
        if group not in tpl.env:
            raise InvalidSpec(
                f"Template {tpl.name!r} has no env group {group!r}.",
                hint="Env groups: " + ", ".join(sorted(tpl.env)),
            )
        for key in values:
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                raise InvalidSpec(f"{key!r} isn't a valid environment variable name.")
        gens.append(
            {
                "name": tpl.env[group],
                "behavior": "merge",
                "literals": [f"{k_}={v}" for k_, v in sorted(values.items())],
            }
        )
    if gens:
        k["configMapGenerator"] = gens
    if patches:
        k["patches"] = [_check_patch(p) for p in patches]
    return k


def _check_patch(p: dict) -> dict:
    if not isinstance(p, dict) or "patch" not in p:
        raise InvalidSpec("Each patch needs a `patch` field (strategic merge or JSON 6902) and usually a `target`.")
    out = {"patch": str(p["patch"])}
    target = p.get("target")
    if target is not None:
        if not isinstance(target, dict):
            raise InvalidSpec("A patch `target` must be an object like {kind: Deployment, name: care-backend}.")
        kind = target.get("kind")
        if kind and kind not in ALLOWED_KINDS:
            raise InvalidSpec(f"Patches can't target {kind} objects.")
        out["target"] = {k: v for k, v in target.items() if k in ("group", "version", "kind", "name", "labelSelector", "annotationSelector")}
    return out


def kustomize_build(cfg: Config, tpl: Template, kustomization: dict) -> str:
    with tempfile.TemporaryDirectory(prefix="mayfly-") as d:
        shutil.copytree(tpl.dir, Path(d) / "template", ignore=shutil.ignore_patterns("profiles", "template.yaml"))
        overlay = Path(d) / "overlay"
        overlay.mkdir()
        (overlay / "kustomization.yaml").write_text(yaml.safe_dump(kustomization, sort_keys=False))
        cmd = [cfg.kustomize, "build", str(overlay)]
        if cfg.kustomize.endswith("kubectl"):
            cmd = [cfg.kustomize, "kustomize", str(overlay)]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if proc.returncode != 0:
            err = proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "unknown error"
            raise InvalidSpec(f"The overlay doesn't build: {err}", hint="Check raw patches and env values.")
        return proc.stdout


def render(
    cfg: Config,
    tpl: Template,
    ident: Identity,
    components: list[str],
    pinned: dict[str, tuple[str, str]],
    env: dict[str, dict[str, str]],
    patches: list[dict],
) -> Rendered:
    k = build_kustomization(tpl, ident, components, pinned, env, patches)
    out = kustomize_build(cfg, tpl, k)
    out = substitute(out, ident.variables(cfg.hosts.zone))
    rendered = Rendered.from_yaml(out, yaml.safe_dump(k, sort_keys=False))
    for obj in rendered.objects + list(rendered.steps.values()) + list(rendered.actions.values()):
        police(cfg, ident, obj)
    return rendered


# --- policy -------------------------------------------------------------------


def _pod_spec(obj: dict) -> dict | None:
    kind = obj.get("kind")
    spec = obj.get("spec", {})
    if kind in ("Deployment", "StatefulSet", "Job"):
        return spec.setdefault("template", {}).setdefault("spec", {})
    return None


def police(cfg: Config, ident: Identity, obj: dict) -> None:
    """Enforce the platform rules on one rendered object, in place."""
    kind = obj.get("kind")
    meta = obj.setdefault("metadata", {})
    name = meta.get("name", "?")
    if kind not in ALLOWED_KINDS:
        raise InvalidSpec(f"Templates can't create {kind} objects ({name}).")
    meta["namespace"] = ident.namespace
    meta.setdefault("labels", {})[LABEL_INSTANCE] = ident.id
    anns = meta.get("annotations") or {}
    for a in [a for a in anns if a.startswith("gethomepage.dev/")]:
        anns.pop(a)  # throwaway instances never get an app-gallery tile

    if kind == "Ingress":
        allowed_hosts = set(ident.hosts.values())
        for rule in obj.get("spec", {}).get("rules", []):
            if rule.get("host") not in allowed_hosts:
                raise InvalidSpec(f"Ingress {name} uses host {rule.get('host')!r}, which isn't this instance's.")
        obj["spec"].pop("tls", None)  # TLS ends at the Cloudflare edge

    if kind == "Service" and obj.get("spec", {}).get("type") in ("NodePort", "LoadBalancer"):
        raise InvalidSpec(f"Service {name} can't be {obj['spec']['type']}; instances are reachable only through their Ingress.")

    if kind == "PersistentVolumeClaim":
        sc = obj.get("spec", {}).get("storageClassName")
        if sc not in (None, "local-path"):
            raise InvalidSpec(f"PVC {name} must use the default local-path class (it dies with the instance).")

    pod = _pod_spec(obj)
    if pod is None:
        return
    for bad in ("hostNetwork", "hostPID", "hostIPC"):
        if pod.get(bad):
            raise InvalidSpec(f"{kind} {name} can't use {bad}.")
    for vol in pod.get("volumes", []) or []:
        if "hostPath" in vol:
            raise InvalidSpec(f"{kind} {name} can't mount a hostPath volume.")
    containers = (pod.get("containers") or []) + (pod.get("initContainers") or [])
    if not pod.get("containers"):
        raise InvalidSpec(f"{kind} {name} has no containers.")
    for c in containers:
        image = c.get("image", "")
        images.check_allowed(image, cfg.image_allowlist)
        sc = c.get("securityContext") or {}
        if sc.get("privileged") or sc.get("allowPrivilegeEscalation") is True:
            raise InvalidSpec(f"Container {c.get('name')} in {name} can't be privileged.")
        for port in c.get("ports", []) or []:
            if port.get("hostPort"):
                raise InvalidSpec(f"Container {c.get('name')} in {name} can't use a hostPort.")
    pod["automountServiceAccountToken"] = False
    pod.setdefault("enableServiceLinks", False)
    if cfg.scheduling.priority_class:
        pod["priorityClassName"] = cfg.scheduling.priority_class
    if cfg.scheduling.node_selector:
        pod.setdefault("nodeSelector", {}).update(cfg.scheduling.node_selector)
    if cfg.scheduling.tolerations:
        pod["tolerations"] = (pod.get("tolerations") or []) + copy.deepcopy(cfg.scheduling.tolerations)
    tmeta = obj["spec"]["template"].setdefault("metadata", {})
    tmeta.setdefault("labels", {})[LABEL_INSTANCE] = ident.id
