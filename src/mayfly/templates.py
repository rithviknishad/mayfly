"""Templates: the data that keeps the engine generic.

A template is a directory:

    templates/<name>/
      template.yaml        what the engine needs to know (this module's models)
      base/                kustomize base; Jobs here run as pipeline steps or actions
      components/<c>/      kustomize Components a caller can switch on
      profiles/<p>.yaml    named presets: components + params + env + images

Jobs are rendered with everything else, so kustomize rewrites their
namespace, images and ConfigMap names, but they are applied only when a
pipeline step or an action asks for them. A Job opts in with the label
`mayfly.rithviknishad.dev/step: <step>` or `.../action: <action>`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, PrivateAttr, model_validator

from .errors import InvalidSpec, NotFound


class Condition(BaseModel):
    """Shown or run only when a component is on (or off)."""

    component: str | None = None
    not_component: str | None = None

    def holds(self, components: set[str]) -> bool:
        if self.component and self.component not in components:
            return False
        if self.not_component and self.not_component in components:
            return False
        return True


class ImageSlot(BaseModel):
    name: str  # image name as written in the manifests (kustomize `images:` key)
    title: str = ""
    default: str  # image reference used when the caller passes nothing
    # git ref -> image reference, for refs that have a published image
    refs: dict[str, str] = Field(default_factory=dict)
    # Fallback for other refs, e.g. "ghcr.io/x/y:{ref}". {ref} is slugified.
    pattern: str | None = None
    when: Condition | None = None


class Component(BaseModel):
    title: str = ""
    description: str = ""
    excludes: list[str] = Field(default_factory=list)


class Param(BaseModel):
    type: Literal["string", "boolean", "integer"] = "string"
    title: str = ""
    description: str = ""
    default: Any = None
    enum: list[Any] | None = None


class GenSpec(BaseModel):
    random: Literal["hex", "urlsafe"] | None = None
    length: int = 32
    jwks: Literal["rsa"] | None = None


class SecretSpec(BaseModel):
    name: str
    generate: dict[str, GenSpec] = Field(default_factory=dict)
    # Values built from generated ones: "postgres://care:${POSTGRES_PASSWORD}@..."
    derive: dict[str, str] = Field(default_factory=dict)


class Step(BaseModel):
    name: str
    title: str = ""
    state: Literal["provisioning", "seeding"] = "provisioning"
    job: str | None = None  # name of a step Job in the rendered output
    wait: list[str] = Field(default_factory=list)  # Deployments that must be Available
    timeout: str | None = None
    # Builds the golden database: runs (against the build database) only
    # when no golden exists for this instance's key, and is skipped otherwise.
    golden: bool = False

    @model_validator(mode="after")
    def _one(self):
        if bool(self.job) == bool(self.wait):
            raise ValueError(f"step {self.name}: set exactly one of job or wait")
        return self


class GoldenKey(BaseModel):
    """What decides a golden database's contents. Instances whose key
    matches share one golden. The golden steps' images and commands are
    always part of the key."""

    images: list[str] = Field(default_factory=list)  # image slots (digest)
    components: list[str] = Field(default_factory=list)  # components that change the data
    env_groups: list[str] = Field(default_factory=list)  # env overrides that count...
    ignore_env: list[str] = Field(default_factory=list)  # ...except these keys


class DatabaseSpec(BaseModel):
    """The instance gets a database on the shared Postgres.

    Mayfly writes a Secret named `secret` with DATABASE_URL (the instance
    database) and BUILD_DATABASE_URL (where golden steps write; the same
    as DATABASE_URL when no build is needed), plus POSTGRES_HOST/PORT/
    USER/PASSWORD/DB.
    """

    secret: str
    golden: GoldenKey = Field(default_factory=GoldenKey)
    # Rolled after reset_database (e.g. Redis, to flush caches and queues,
    # and workers that hold connections).
    reset_restart: list[str] = Field(default_factory=list)


class Action(BaseModel):
    title: str = ""
    description: str = ""
    job: str
    # Rolled after the Job succeeds, e.g. workers that hold DB connections.
    restart: list[str] = Field(default_factory=list)


class Login(BaseModel):
    username: str
    password: str
    note: str = ""
    when: Condition | None = None


class Url(BaseModel):
    name: str
    path: str = "/"
    host: str | None = None  # named host; primary when unset
    when: Condition | None = None


class Profile(BaseModel):
    name: str = ""
    title: str = ""
    description: str = ""
    components: list[str] = Field(default_factory=list)
    params: dict[str, Any] = Field(default_factory=dict)
    env: dict[str, dict[str, str]] = Field(default_factory=dict)
    # Image slot -> ref or full image reference, used when the caller names
    # none for that slot. Lets a profile ship a plug-carrying image variant
    # (images/variants.yaml) that its env and plug configs depend on.
    images: dict[str, str] = Field(default_factory=dict)
    ttl: str | None = None


class Template(BaseModel):
    name: str
    title: str = ""
    description: str = ""
    hosts: list[str] = Field(default_factory=lambda: ["app"])
    images: dict[str, ImageSlot] = Field(default_factory=dict)
    components: dict[str, Component] = Field(default_factory=dict)
    params: dict[str, Param] = Field(default_factory=dict)
    # env group -> ConfigMap name in the base that overrides merge into
    env: dict[str, str] = Field(default_factory=dict)
    secrets: list[SecretSpec] = Field(default_factory=list)
    database: DatabaseSpec | None = None
    pipeline: list[Step] = Field(default_factory=list)
    actions: dict[str, Action] = Field(default_factory=dict)
    logins: list[Login] = Field(default_factory=list)
    urls: list[Url] = Field(default_factory=list)
    default_profile: str | None = None
    # Deployment name -> short label shown to people (e.g. "api").
    component_labels: dict[str, str] = Field(default_factory=dict)

    _dir: Path = PrivateAttr()
    _profiles: dict[str, Profile] = PrivateAttr(default_factory=dict)

    @property
    def dir(self) -> Path:
        return self._dir

    @property
    def profiles(self) -> dict[str, Profile]:
        return self._profiles

    def profile(self, name: str | None) -> Profile:
        name = name or self.default_profile
        if not name:
            return Profile(name="")
        if name not in self._profiles:
            raise InvalidSpec(
                f"Template {self.name!r} has no profile {name!r}.",
                hint=f"Profiles: {', '.join(sorted(self._profiles)) or 'none'}.",
            )
        return self._profiles[name]

    def component_path(self, name: str) -> Path:
        return self._dir / "components" / name

    def summary(self) -> dict:
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "default_profile": self.default_profile,
            "profiles": {
                n: {
                    "title": p.title,
                    "description": p.description,
                    "components": p.components,
                    "params": p.params,
                    "images": p.images,
                    "ttl": p.ttl,
                }
                for n, p in sorted(self._profiles.items())
            },
            "components": {n: c.model_dump() for n, c in self.components.items()},
            "params": {n: p.model_dump() for n, p in self.params.items()},
            "images": {
                n: {"title": s.title, "default": s.default, "refs": sorted(s.refs), "pattern": s.pattern}
                for n, s in self.images.items()
            },
            "env_groups": sorted(self.env),
            "database": "shared Postgres, cloned from a golden template" if self.database else None,
            "actions": {n: {"title": a.title, "description": a.description} for n, a in self.actions.items()},
        }


def load_template(path: Path) -> Template:
    data = yaml.safe_load((path / "template.yaml").read_text())
    tpl = Template.model_validate(data)
    tpl._dir = path.resolve()
    for comp in tpl.components:
        if not (tpl.component_path(comp) / "kustomization.yaml").exists():
            raise ValueError(f"{tpl.name}: component {comp} has no kustomization.yaml")
    pdir = path / "profiles"
    if pdir.is_dir():
        for f in sorted(pdir.glob("*.yaml")):
            p = Profile.model_validate(yaml.safe_load(f.read_text()) or {})
            p.name = p.name or f.stem
            unknown = set(p.components) - set(tpl.components)
            if unknown:
                raise ValueError(f"{tpl.name}/{p.name}: unknown components {sorted(unknown)}")
            unknown = set(p.images) - set(tpl.images)
            if unknown:
                raise ValueError(f"{tpl.name}/{p.name}: unknown image slots {sorted(unknown)}")
            tpl._profiles[p.name] = p
    if tpl.default_profile and tpl.default_profile not in tpl._profiles:
        raise ValueError(f"{tpl.name}: default_profile {tpl.default_profile} not found")
    if any(s.golden for s in tpl.pipeline) and not tpl.database:
        raise ValueError(f"{tpl.name}: golden steps need a `database` section")
    if tpl.database:
        unknown = (set(tpl.database.golden.images) - set(tpl.images)) | (set(tpl.database.golden.components) - set(tpl.components))
        if unknown:
            raise ValueError(f"{tpl.name}: database.golden names unknown slots/components {sorted(unknown)}")
    return tpl


class Catalog:
    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.templates: dict[str, Template] = {}
        for d in sorted(self.root.iterdir()) if self.root.is_dir() else []:
            if (d / "template.yaml").exists():
                t = load_template(d)
                self.templates[t.name] = t

    def get(self, name: str) -> Template:
        try:
            return self.templates[name]
        except KeyError:
            raise NotFound(
                f"No template named {name!r}.",
                hint=f"Templates: {', '.join(sorted(self.templates)) or 'none'}.",
            )
