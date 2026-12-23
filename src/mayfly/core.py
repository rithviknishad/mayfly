"""The one implementation behind MCP, REST and the portal.

State lives on the instance namespace (labels + annotations) and in the
`mayfly-spec` ConfigMap inside it, so this process can restart at any time.
Provisioning is level-triggered: `reconcile()` looks at each instance and
moves it one step along its template's pipeline.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import secrets
import time
from datetime import UTC, datetime, timedelta

from lightkube import ApiError

from . import (
    ANN,
    LABEL_MANAGED,
    LABEL_NAME,
    LABEL_OWNER,
    LABEL_TEMPLATE,
    durations,
    fence,
    hosts,
    images,
    pg as pgmod,
    secretgen,
)
from .audit import Audit
from .config import Config
from .dns import Provider
from .dnscheck import Propagation
from .errors import Conflict, InvalidSpec, LimitReached, MayflyError, NotFound, Unavailable
from .kube import Kube, gather_limited
from .models import (
    REAPER,
    Actor,
    ComponentStatus,
    CreateRequest,
    DatabaseInfo,
    Diagnosis,
    Instance,
    Link,
    Login,
    TimelineEntry,
)
from .render import Identity, Rendered, render
from .templates import Catalog, Template

log = logging.getLogger("mayfly")

A_CREATED = f"{ANN}/created-at"
A_EXPIRES = f"{ANN}/expires-at"
A_OWNER = f"{ANN}/owner"
A_CREATED_BY = f"{ANN}/created-by"
A_PROFILE = f"{ANN}/profile"
A_NAME = f"{ANN}/name"
A_STATE = f"{ANN}/state"
A_STEPS = f"{ANN}/steps"
A_STEP_INDEX = f"{ANN}/step-index"
A_STEP_STARTED = f"{ANN}/step-started-at"
A_MESSAGE = f"{ANN}/message"
A_HOSTS = f"{ANN}/hosts"
A_DNS = f"{ANN}/dns-records"
A_TIMELINE = f"{ANN}/timeline"
A_COMPONENTS = f"{ANN}/components"
A_IMAGES = f"{ANN}/images"
A_GOLDEN = f"{ANN}/golden"  # the golden database this instance is (or will be) cloned from
A_BUILD = f"{ANN}/golden-build"  # build database, until the golden is published
A_GOLDEN_HIT = f"{ANN}/golden-hit"  # "true" when the golden already existed at create
# Set once create has applied everything. The provisioning loop leaves an
# instance alone until then; otherwise it can see a namespace whose
# Deployments don't exist yet and call the wait step done.
A_APPLIED = f"{ANN}/applied"

SPEC_CM = "mayfly-spec"
PUBLISH = "publish"  # engine step after the golden steps of a cold build
SYSTEM_OWNER = "mayfly:"  # owners like mayfly:warm don't count against caps
BAD_WAIT = {
    "CrashLoopBackOff",
    "ImagePullBackOff",
    "ErrImagePull",
    "InvalidImageName",
    "CreateContainerConfigError",
    "CreateContainerError",
}


def now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def parse_iso(s: str | None) -> datetime | None:
    if not s:
        return None
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def owner_hash(owner: str) -> str:
    return hashlib.sha256(owner.encode()).hexdigest()[:16]


def _j(value) -> str:
    return json.dumps(value, separators=(",", ":"), default=str)


class Mayfly:
    def __init__(
        self,
        cfg: Config,
        kube: Kube,
        dns: Provider,
        catalog: Catalog,
        resolver: images.Resolver | None = None,
        pg: pgmod.Pg | None = None,
        audit: Audit | None = None,
    ):
        self.cfg = cfg
        self.kube = kube
        self.dns = dns
        self.catalog = catalog
        self.resolver = resolver or images.Resolver()
        self.pg = pg
        # Every change below is recorded here (see audit.py): the one record
        # that outlives the instance namespaces.
        self.audit = audit or Audit()
        self.strategy = hosts.strategy(cfg.hosts)
        # Only when Mayfly makes the records: then they're new, and a lookup
        # before they reach the nameservers gets NXDOMAIN cached downstream.
        self.propagation = Propagation(cfg.hosts.zone) if cfg.dns.provider == "cloudflare" else None
        self.wake = asyncio.Event()
        self._create_lock = asyncio.Lock()

    # --- reading ----------------------------------------------------------------

    def _from_ns(self, ns) -> Instance:
        a = ns.metadata.annotations or {}
        labels = ns.metadata.labels or {}
        steps = json.loads(a.get(A_STEPS) or "[]")
        idx = int(a.get(A_STEP_INDEX) or 0)
        state = a.get(A_STATE, "provisioning")
        expires = parse_iso(a.get(A_EXPIRES)) or now()
        if ns.status and ns.status.phase == "Terminating":
            state = "destroying"
        elif expires <= now() and state != "destroying":
            state = "expired"
        hosts_ = json.loads(a.get(A_HOSTS) or "{}")
        comps = json.loads(a.get(A_COMPONENTS) or "[]")
        tpl_name = labels.get(LABEL_TEMPLATE, "")
        tpl = self.catalog.templates.get(tpl_name)
        primary = next(iter(hosts_.values()), None)
        origin = f"{self.cfg.hosts.scheme}://{primary}" if primary else None
        urls, logins, step_title = [], [], None
        if tpl:
            cs = set(comps)
            for u in tpl.urls:
                if u.when and not u.when.holds(cs):
                    continue
                h = hosts_.get(u.host) if u.host else primary
                if h:
                    urls.append(Link(name=u.name, url=f"{self.cfg.hosts.scheme}://{h}{u.path}"))
            for lg in tpl.logins:
                if lg.when and not lg.when.holds(cs):
                    continue
                logins.append(Login(username=lg.username, password=lg.password, note=lg.note))
            if idx < len(steps):
                step_title = (
                    "Publish golden database"
                    if steps[idx] == PUBLISH
                    else next((s.title for s in tpl.pipeline if s.name == steps[idx]), None)
                )
        timeline = [TimelineEntry(**t) for t in json.loads(a.get(A_TIMELINE) or "[]")]
        database = None
        if a.get(A_GOLDEN):
            database = DatabaseInfo(
                golden=a[A_GOLDEN],
                cloned_from_existing=a.get(A_GOLDEN_HIT) == "true",
                building=bool(a.get(A_BUILD)),
            )
        return Instance(
            id=ns.metadata.name,
            namespace=ns.metadata.name,
            template=tpl_name,
            profile=a.get(A_PROFILE) or None,
            name=a.get(A_NAME, labels.get(LABEL_NAME, "")),
            owner=a.get(A_OWNER, ""),
            created_by=a.get(A_CREATED_BY, ""),
            created_at=parse_iso(a.get(A_CREATED)) or ns.metadata.creationTimestamp or now(),
            expires_at=expires,
            state=state,
            step=steps[idx] if idx < len(steps) and state in ("provisioning", "seeding") else None,
            step_title=step_title if state in ("provisioning", "seeding") else None,
            step_index=min(idx + 1, len(steps)),
            step_count=len(steps),
            message=a.get(A_MESSAGE) or None,
            hosts=hosts_,
            app_url=origin,
            urls=urls,
            logins=logins,
            components_enabled=comps,
            portal_url=f"{self.cfg.public_url}/i/{ns.metadata.name}",
            timeline=timeline,
            database=database,
        )

    async def list(self, owner: str | None = None, template: str | None = None) -> list[Instance]:
        out = []
        for ns in await self.kube.managed_namespaces():
            inst = self._from_ns(ns)
            if owner and inst.owner != owner:
                continue
            if template and inst.template != template:
                continue
            out.append(inst)
        return sorted(out, key=lambda i: i.created_at, reverse=True)

    async def _ns(self, ident: str):
        ns = await self.kube.namespace(ident) if ident.startswith(self.cfg.hosts.prefix) else None
        if ns is None:
            raise NotFound(f"No instance {ident!r}.", hint="list_instances shows the live ones.")
        return ns

    async def get(self, ident: str, detail: bool = False) -> Instance:
        ns = await self._ns(ident)
        inst = self._from_ns(ns)
        if detail:
            inst.components = await self._components(inst)
            cm = await self.kube.configmap(ident, SPEC_CM)
            if cm and cm.data and "request.json" in cm.data:
                inst.spec = json.loads(cm.data["request.json"])
        return inst

    async def _components(self, inst: Instance) -> list[ComponentStatus]:
        tpl = self.catalog.templates.get(inst.template)
        labels = tpl.component_labels if tpl else {}
        if inst.state == "destroying":
            return []
        deps, jobs, pods = await asyncio.gather(
            self.kube.deployments(inst.namespace), self.kube.jobs(inst.namespace), self.kube.pods(inst.namespace)
        )
        problems = _pod_problems(pods)
        out = []
        for d in sorted(deps, key=lambda d: d.metadata.name):
            want = d.spec.replicas if d.spec.replicas is not None else 1
            avail = (d.status.availableReplicas or 0) if d.status else 0
            sel = (d.spec.selector.matchLabels or {}) if d.spec.selector else {}
            prob = next((m for p, m in problems if _matches(p, sel)), None)
            out.append(
                ComponentStatus(
                    name=d.metadata.name,
                    label=labels.get(d.metadata.name, d.metadata.name),
                    kind="Deployment",
                    ready=avail >= want and want > 0,
                    detail=f"{avail}/{want}",
                    problem=prob,
                )
            )
        for j in sorted(jobs, key=lambda j: j.metadata.creationTimestamp or now()):
            st = j.status
            if st and (st.succeeded or 0) > 0:
                detail, ready = "completed", True
            elif _job_failed(j):
                detail, ready = "failed", False
            else:
                detail, ready = "running", False
            prob = next((m for p, m in problems if (p.metadata.labels or {}).get("job-name") == j.metadata.name), None)
            out.append(
                ComponentStatus(
                    name=j.metadata.name,
                    label=labels.get(j.metadata.name, j.metadata.name),
                    kind="Job",
                    ready=ready,
                    detail=detail,
                    problem=prob,
                )
            )
        return out

    # --- creating ---------------------------------------------------------------

    def _plan(self, req: CreateRequest, tpl: Template) -> tuple[list[str], dict, timedelta, dict]:
        profile = tpl.profile(req.profile)
        comps = list(profile.components)
        for c, on in req.components.items():
            if c not in tpl.components:
                raise InvalidSpec(
                    f"Template {tpl.name!r} has no component {c!r}.",
                    hint="Components: " + ", ".join(sorted(tpl.components)),
                )
            if on and c not in comps:
                comps.append(c)
            if not on and c in comps:
                comps.remove(c)
        for c in comps:
            clash = set(tpl.components[c].excludes) & set(comps)
            if clash:
                raise InvalidSpec(f"Component {c!r} can't be combined with {', '.join(sorted(clash))}.")
        params = {k: p.default for k, p in tpl.params.items()}
        params.update(profile.params)
        for k, v in req.params.items():
            if k not in tpl.params:
                raise InvalidSpec(f"Template {tpl.name!r} has no parameter {k!r}.")
            p = tpl.params[k]
            if p.enum and v not in p.enum:
                raise InvalidSpec(f"{k} must be one of {p.enum}.")
            params[k] = v
        lim = self.cfg.limits
        ttl_text = req.ttl or profile.ttl or lim.default_ttl
        try:
            ttl = durations.parse(ttl_text)
        except ValueError as e:
            raise InvalidSpec(str(e))
        if ttl > lim.td("max_ttl"):
            raise InvalidSpec(f"TTL {ttl_text} is longer than the {lim.max_ttl} maximum.", hint="Ask for less and extend later.")
        env: dict[str, dict[str, str]] = {}
        for src in (profile.env, req.env):
            for group, values in src.items():
                env.setdefault(group, {}).update({k: str(v) for k, v in values.items()})
        return comps, params, ttl, env

    async def create(self, req: CreateRequest, actor: Actor) -> Instance:
        asked = {"template": req.template, **req.model_dump(mode="json", exclude_defaults=True)}
        async with self.audit.track(actor, "create", template=req.template, detail={"request": asked}) as ev:
            inst = await self._create(req, actor, ev)
            ev.instance, ev.owner = inst.id, inst.owner
            if inst.state == "failed":
                ev.ok, ev.message = False, inst.message
            return inst

    async def _create(self, req: CreateRequest, actor: Actor, ev) -> Instance:
        tpl = self.catalog.get(req.template)
        comps, params, ttl, env = self._plan(req, tpl)
        profile = tpl.profile(req.profile)
        owner = (req.owner or actor.id).strip()[:120]
        ev.owner = owner
        name_slug = hosts.slugify(req.name)[:40].strip("-")
        if not name_slug:
            raise InvalidSpec("The name needs at least one letter or digit.")

        if tpl.database and not self.pg:
            raise Unavailable(
                f"Template {tpl.name!r} needs the shared Postgres, which isn't configured.",
                hint="Set database.host in the Mayfly config and MAYFLY_PG_PASSWORD (systems.nix: just mayfly-deploy).",
            )
        system = owner.startswith(SYSTEM_OWNER)

        async with self._create_lock:
            live = [i for i in await self.list() if i.state not in ("expired", "destroying")]
            for i in live:
                if i.owner == owner and i.template == tpl.name and hosts.slugify(i.name) == name_slug:
                    ev.detail["reused"] = True
                    return i  # idempotent retry
            counted = [i for i in live if not i.owner.startswith(SYSTEM_OWNER)]
            if not system and len(counted) >= self.cfg.limits.max_instances:
                raise LimitReached(
                    f"All {self.cfg.limits.max_instances} instance slots are in use.",
                    hint="Destroy one you no longer need (list_instances shows them), or wait for one to expire.",
                )
            mine = [i for i in live if i.owner == owner]
            if not system and len(mine) >= self.cfg.limits.max_per_owner:
                raise LimitReached(
                    f"{owner} already has {len(mine)} instances, the per-owner maximum.",
                    hint="Reuse one (reset_database gives it a fresh DB) or destroy one: " + ", ".join(i.id for i in mine),
                )

            # Images: choose, check, pin. Slots whose condition fails are skipped.
            pinned: dict[str, tuple[str, str]] = {}
            shown: dict[str, str] = {}
            for slot_name, slot in tpl.images.items():
                if slot.when and not slot.when.holds(set(comps)):
                    continue
                ref = images.choose(slot_name, slot, req.images.get(slot_name) or profile.images.get(slot_name))
                images.check_allowed(ref, self.cfg.image_allowlist)
                name, digest = await self.resolver.pin(ref)
                pinned[slot_name] = (name, digest)
                shown[slot_name] = f"{images.normalize(ref)}@{digest}"
            for slot_name in req.images:
                if slot_name not in tpl.images:
                    raise InvalidSpec(f"Template {tpl.name!r} has no image slot {slot_name!r}.")

            ident = hosts.make_id(self.cfg.hosts, tpl.name, name_slug)
            fqdns = self.strategy.hosts(ident, tpl.hosts)
            identity = Identity(id=ident, namespace=ident, hosts=fqdns, scheme=self.cfg.hosts.scheme)
            rendered = await asyncio.to_thread(render, self.cfg, tpl, identity, comps, pinned, env, req.patches)

            # Database: clone a golden that already has this key's contents,
            # or build it (the golden steps run, then `publish`).
            golden = build = None
            hit = False
            key_data: dict = {}
            if tpl.database:
                key, key_data = golden_key(tpl, rendered, pinned, comps, env)
                golden = pgmod.golden_name(tpl.name, key)
                hit = await self.pg.golden_exists(golden)
                if not hit:
                    build = pgmod.build_name(golden)
            steps = []
            for s in tpl.pipeline:
                present = (s.job and s.name in rendered.steps) or (s.wait and _present(rendered, s.wait))
                if not present or (s.golden and hit):
                    continue
                steps.append(s.name)
            if build:
                golden_steps = [s.name for s in tpl.pipeline if s.golden and s.name in steps]
                at = steps.index(golden_steps[-1]) + 1 if golden_steps else 0
                steps.insert(at, PUBLISH)

            created = now()
            expires = created + ttl
            state = _state_for(tpl, steps, 0) if steps else "ready"
            timeline = [{"step": "created", "title": "Namespace and DNS", "at": iso(created)}]
            labels = {
                LABEL_MANAGED: "true",
                LABEL_TEMPLATE: tpl.name,
                LABEL_OWNER: owner_hash(owner),
                LABEL_NAME: name_slug,
                "pod-security.kubernetes.io/enforce": "baseline",
            }
            annotations = {
                A_CREATED: iso(created),
                A_EXPIRES: iso(expires),
                A_OWNER: owner,
                A_CREATED_BY: actor.id,
                A_PROFILE: tpl.profile(req.profile).name or "",
                A_NAME: req.name,
                A_STATE: state,
                A_STEPS: _j(steps),
                A_STEP_INDEX: "0",
                A_STEP_STARTED: iso(created),
                A_HOSTS: _j(fqdns),
                A_COMPONENTS: _j(comps),
                A_IMAGES: _j(shown),
                A_TIMELINE: _j(timeline),
            }
            if golden:
                annotations[A_GOLDEN] = golden
                annotations[A_GOLDEN_HIT] = "true" if hit else "false"
                annotations[A_BUILD] = build or ""
            # Claim first: from here on the reaper owns the namespace, even if
            # a later step fails. The database comes after, so a database
            # without a namespace is always safe to sweep.
            await self.kube.create_namespace(ident, labels, annotations)
            ev.instance = ident
            ev.detail.update(
                profile=annotations[A_PROFILE] or None,
                ttl=durations.canonical(ttl),
                expires_at=iso(expires),
                components=comps,
                images=shown,
                hosts=fqdns,
            )
            if golden:
                ev.detail["database"] = {"golden": golden, "cloned_from_existing": hit}

        try:
            await self._retry_forbidden(self.kube.apply, fence.role_binding(self.cfg, ident))
            records = {}
            for fqdn in fqdns.values():
                records[fqdn] = await self.dns.ensure(fqdn, ident)
            await self.kube.annotate_namespace(ident, {A_DNS: _j(records)})
            for obj in fence.objects(self.cfg, ident, ident):
                await self._retry_forbidden(self.kube.apply, obj)
            for spec in tpl.secrets:
                await self.kube.create_if_missing(
                    {
                        "apiVersion": "v1",
                        "kind": "Secret",
                        "metadata": {"name": spec.name, "namespace": ident, "labels": {LABEL_MANAGED: "true"}},
                        "type": "Opaque",
                        "stringData": secretgen.generate(spec),
                    }
                )
            if tpl.database:
                await self._setup_database(ns_name=ident, tpl=tpl, golden=golden, build=build, key_data=key_data)
            request_doc = req.model_dump(mode="json")
            request_doc.update({"owner": owner, "components_resolved": comps, "params_resolved": params, "ttl": durations.canonical(ttl)})
            await self.kube.apply(
                {
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": SPEC_CM, "namespace": ident, "labels": {LABEL_MANAGED: "true"}},
                    "data": {
                        "request.json": json.dumps(request_doc, indent=2),
                        "kustomization.yaml": rendered.kustomization,
                        "rendered.yaml": rendered.to_yaml(),
                    },
                }
            )
            for obj in rendered.objects:
                await self.kube.apply(obj)
            await self.kube.annotate_namespace(ident, {A_APPLIED: "true"})
        except Exception as e:  # leave a failed instance behind to inspect
            msg = e.message if isinstance(e, MayflyError) else f"{type(e).__name__}: {e}"
            log.exception("create %s failed", ident)
            await self._set(ident, state="failed", message=f"Create failed: {msg}")
        self.wake.set()
        return await self.get(ident)

    async def _setup_database(self, ns_name: str, tpl: Template, golden: str, build: str | None, key_data: dict) -> None:
        """Role, connection Secret, and the database itself (warm: a clone;
        cold: an empty build database the golden steps fill)."""
        role = pgmod.instance_name(ns_name)
        password = secrets.token_hex(24)
        await self.pg.ensure_role(role, password)
        url = self.pg.url(role, password, role)
        build_url = url
        if build:
            # Golden steps run as a separate role that never owns a database
            # (see pg.build_role_name).
            build_role, build_password = pgmod.build_role_name(ns_name), secrets.token_hex(24)
            await self.pg.ensure_role(build_role, build_password)
            build_url = self.pg.url(build_role, build_password, build)
        await self.kube.create_if_missing(
            {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": tpl.database.secret, "namespace": ns_name, "labels": {LABEL_MANAGED: "true"}},
                "type": "Opaque",
                "stringData": {
                    "DATABASE_URL": url,
                    "BUILD_DATABASE_URL": build_url,
                    "POSTGRES_HOST": self.cfg.database.host,
                    "POSTGRES_PORT": str(self.cfg.database.port),
                    "POSTGRES_USER": role,
                    "POSTGRES_PASSWORD": password,
                    "POSTGRES_DB": role,
                },
            }
        )
        ns = await self.kube.namespace(ns_name)
        if build:
            await self.pg.prepare_build(build, pgmod.build_role_name(ns_name), {**key_data, "golden": golden, "instance": ns_name})
            entry = ("database", f"Building golden database {golden}")
        else:
            secs = await self.pg.clone(golden, role, role)
            entry = ("database", f"Database cloned from {golden} in {secs:.1f}s")
        await self._set(ns_name, **{A_TIMELINE: await self._timeline(ns, *entry)})

    async def _retry_forbidden(self, fn, *args):
        # A fresh RoleBinding can take a moment to reach the authorizer cache.
        for attempt in range(10):
            try:
                return await fn(*args)
            except ApiError as e:
                if e.status.code != 403 or attempt == 9:
                    raise
                await asyncio.sleep(0.5)

    async def _set(self, ident: str, state: str | None = None, message: str | None = "", **extra) -> None:
        ann: dict[str, str | None] = {}
        if state:
            ann[A_STATE] = state
        if message != "":
            ann[A_MESSAGE] = message
        ann.update(extra)
        await self.kube.annotate_namespace(ident, ann)

    async def _timeline(self, ns, step: str, title: str) -> str:
        tl = json.loads((ns.metadata.annotations or {}).get(A_TIMELINE) or "[]")
        tl.append({"step": step, "title": title, "at": iso(now())})
        return _j(tl[-30:])

    # --- provisioning -----------------------------------------------------------

    async def reconcile(self) -> None:
        nss = await self.kube.managed_namespaces()
        await gather_limited([self._reconcile_one(ns) for ns in nss])

    async def _reconcile_one(self, ns) -> None:
        ident = ns.metadata.name
        try:
            inst = self._from_ns(ns)
            if inst.state not in ("provisioning", "seeding"):
                return
            a = ns.metadata.annotations or {}
            if a.get(A_APPLIED) != "true":
                if now() - inst.created_at > timedelta(minutes=5):
                    await self._set(ident, state="failed", message="Create didn't finish applying the instance.")
                return
            steps = json.loads(a.get(A_STEPS) or "[]")
            idx = int(a.get(A_STEP_INDEX) or 0)
            tpl = self.catalog.templates.get(inst.template)
            if idx >= len(steps):
                await self._finish(ns, inst)
                return
            name = steps[idx]
            if name == PUBLISH:
                try:
                    title = await self._publish(ns)
                except Exception as e:
                    log.exception("publish %s", ident)
                    msg = str(e).strip().splitlines()[0] if str(e).strip() else type(e).__name__
                    await self._set(ident, state="failed", message=f"Publishing the golden database failed: {msg}")
                    return
                extra = {
                    A_STEP_INDEX: str(idx + 1),
                    A_STEP_STARTED: iso(now()),
                    A_BUILD: "",
                    A_TIMELINE: await self._timeline(ns, PUBLISH, title),
                }
                await self._set(ident, state=_state_for(tpl, steps, idx + 1), message=None, **extra)
                self.wake.set()
                return
            step = next((s for s in tpl.pipeline if s.name == name), None) if tpl else None
            if step is None:
                await self._set(ident, state="failed", message=f"Template no longer defines step {name!r}.")
                return
            started = parse_iso(a.get(A_STEP_STARTED)) or now()
            timeout = durations.parse(step.timeout or self.cfg.limits.step_timeout)
            done, problem = await (self._job_step(ident, name) if step.job else self._wait_step(ident, step.wait, started))
            if done:
                nxt = idx + 1
                extra = {
                    A_STEP_INDEX: str(nxt),
                    A_STEP_STARTED: iso(now()),
                    A_TIMELINE: await self._timeline(ns, name, step.title or name),
                }
                # After the last step, _finish (next pass) checks DNS and
                # marks the instance ready.
                await self._set(ident, state=_state_for(tpl, steps, nxt) if nxt < len(steps) else None, message=None, **extra)
                self.wake.set()
                return
            if problem:
                await self._set(ident, state="failed", message=f"{step.title or name}: {problem}")
                return
            if now() - started > timeout:
                await self._set(
                    ident, state="failed", message=f"{step.title or name} didn't finish within {durations.fmt(timeout)}."
                )
        except Exception:
            log.exception("reconcile %s", ident)

    async def _finish(self, ns, inst: Instance) -> None:
        """Ready once the public names resolve at the zone's nameservers."""
        ident = ns.metadata.name
        a = ns.metadata.annotations or {}
        if self.propagation:
            pending = [h for h in inst.hosts.values() if not await self.propagation.served(h)]
            started = parse_iso(a.get(A_STEP_STARTED)) or now()
            if pending and now() - started < timedelta(minutes=3):
                if a.get(A_MESSAGE) != "Waiting for the public name to resolve.":
                    await self._set(ident, message="Waiting for the public name to resolve.")
                return
            if pending:
                log.warning("%s: %s still not served after 3 minutes; marking ready anyway", ident, pending)
        await self._set(ident, state="ready", message=None, **{A_TIMELINE: await self._timeline(ns, "ready", "Ready")})
        self.wake.set()

    async def _publish(self, ns) -> str:
        """Golden steps are done: the build becomes the golden (unless another
        instance published the same key first), then this instance gets its
        own clone."""
        ident = ns.metadata.name
        a = ns.metadata.annotations or {}
        golden, build = a[A_GOLDEN], a.get(A_BUILD) or ""
        role = pgmod.instance_name(ident)
        won = False
        if build:
            won = await self.pg.publish(build, golden, pgmod.build_role_name(ident))
        secs = await self.pg.clone(golden, role, role)
        how = "Published" if won else "Reused"
        return f"{how} golden database {golden}; cloned in {secs:.1f}s"

    async def _rendered(self, ident: str) -> Rendered:
        cm = await self.kube.configmap(ident, SPEC_CM)
        if not cm or not cm.data:
            raise NotFound(f"{ident} has no stored spec.")
        return Rendered.from_yaml(cm.data.get("rendered.yaml", ""), cm.data.get("kustomization.yaml", ""))

    async def _job_step(self, ident: str, step: str) -> tuple[bool, str | None]:
        rendered = await self._rendered(ident)
        manifest = rendered.steps.get(step)
        if manifest is None:
            return True, None
        name = manifest["metadata"]["name"]
        job = await self.kube.job(ident, name)
        if job is None:
            await self.kube.apply(manifest)
            return False, None
        if job.status and (job.status.succeeded or 0) > 0:
            return True, None
        if _job_failed(job):
            tail = ""
            try:
                lines = [ln for ln in (await self.logs(ident, name, tail=8)).splitlines() if ln.strip() and not ln.startswith("== ")]
                tail = lines[-1].strip() if lines else ""
            except Exception:
                pass
            return False, f"Job {name} failed." + (f" Last log line: {tail}" if tail else "")
        pods = await self.kube.pods(ident, labels={"job-name": name})
        for p, msg in _pod_problems(pods):
            if "ImagePull" in msg or "InvalidImageName" in msg or "CreateContainerConfigError" in msg:
                return False, msg
        return False, None

    async def _wait_step(self, ident: str, names: list[str], started: datetime) -> tuple[bool, str | None]:
        rendered = await self._rendered(ident)
        expected = {o["metadata"]["name"] for o in rendered.objects if o.get("kind") == "Deployment"}
        deps = {d.metadata.name: d for d in await self.kube.deployments(ident)}
        pending = []
        for n in names:
            if n not in expected:
                continue  # switched off by a component (e.g. care-fe in backend-only)
            d = deps.get(n)
            if d is None:
                return False, None  # not applied yet: never "done" by absence
            want = d.spec.replicas if d.spec.replicas is not None else 1
            st = d.status
            ok = st and (st.availableReplicas or 0) >= want and (st.updatedReplicas or 0) >= want
            if not ok:
                pending.append(d)
        if not pending:
            return True, None
        if now() - started > timedelta(minutes=3):
            pods = await self.kube.pods(ident)
            for d in pending:
                sel = (d.spec.selector.matchLabels or {}) if d.spec.selector else {}
                for p, msg in _pod_problems(pods):
                    restarts = max((c.restartCount for c in (p.status.containerStatuses or [])), default=0)
                    if _matches(p, sel) and ("ImagePull" in msg or restarts >= 4):
                        return False, f"{d.metadata.name}: {msg}"
        return False, None

    # --- changing ---------------------------------------------------------------

    async def extend(self, ident: str, ttl: str, actor: Actor) -> Instance:
        async with self.audit.track(actor, "extend", instance=ident, detail={"ttl": ttl}) as ev:
            ns = await self._ns(ident)
            inst = self._from_ns(ns)
            ev.template, ev.owner = inst.template, inst.owner
            if inst.state == "destroying":
                raise Conflict(f"{ident} is being destroyed.")
            lim = self.cfg.limits
            try:
                add = durations.parse(ttl)
            except ValueError as e:
                raise InvalidSpec(str(e))
            if add > lim.td("max_ttl"):
                raise InvalidSpec(f"You can extend by at most {lim.max_ttl} at a time.")
            cap = inst.created_at + lim.td("max_lifetime")
            new = min(max(inst.expires_at, now()) + add, cap)
            msg = None
            if new == cap:
                msg = f"Capped at the {lim.max_lifetime} maximum lifetime."
                ev.detail["capped"] = True
            ev.detail.update(expires_at_before=iso(inst.expires_at), expires_at=iso(new))
            await self._set(ident, message=msg, **{A_EXPIRES: iso(new), A_TIMELINE: await self._timeline(ns, "extended", f"Extended by {ttl} ({actor.id})")})
            return await self.get(ident)

    async def run_action(self, ident: str, action: str, actor: Actor, timeout: float = 180) -> Instance:
        async with self.audit.track(actor, action, instance=ident) as ev:
            ns = await self._ns(ident)
            inst = self._from_ns(ns)
            ev.template, ev.owner = inst.template, inst.owner
            return await self._run_action(ns, inst, action, actor, timeout)

    async def _run_action(self, ns, inst: Instance, action: str, actor: Actor, timeout: float) -> Instance:
        ident = inst.id
        if inst.state not in ("ready", "failed"):
            raise Conflict(f"{ident} is {inst.state}; wait until it's ready.", hint="wait_until_ready blocks until then.")
        tpl = self.catalog.get(inst.template)
        if action == "reset_database" and tpl.database:
            return await self._reset_database(ns, inst, tpl, actor, timeout)
        if action not in tpl.actions:
            raise InvalidSpec(
                f"Template {tpl.name!r} has no action {action!r}.",
                hint="Actions: " + (", ".join(sorted(tpl.actions)) or "none"),
            )
        spec = tpl.actions[action]
        rendered = await self._rendered(ident)
        manifest = rendered.actions.get(action)
        if manifest is None:
            raise InvalidSpec(f"Action {action!r} isn't available with this instance's components.")
        manifest = json.loads(json.dumps(manifest))
        job_name = f"{manifest['metadata']['name']}-{int(time.time())}"
        manifest["metadata"]["name"] = job_name
        manifest.setdefault("spec", {})["ttlSecondsAfterFinished"] = 3600
        await self.kube.apply(manifest)
        deadline = time.monotonic() + timeout
        while True:
            job = await self.kube.job(ident, job_name)
            if job and job.status and (job.status.succeeded or 0) > 0:
                break
            if job and _job_failed(job):
                raise MayflyError(f"{spec.title or action} failed (Job {job_name}).", hint=f"get_logs with component {job_name} shows why.")
            if time.monotonic() > deadline:
                raise MayflyError(f"{spec.title or action} is still running after {int(timeout)}s (Job {job_name}).")
            await asyncio.sleep(2)
        for dep in spec.restart:
            await self.kube.restart(ident, dep)
        while spec.restart and time.monotonic() < deadline:
            deps = {d.metadata.name: d for d in await self.kube.deployments(ident)}
            if all(_rolled(deps.get(n)) for n in spec.restart):
                break
            await asyncio.sleep(2)
        await self._set(ident, **{A_TIMELINE: await self._timeline(ns, action, f"{spec.title or action} ({actor.id})")})
        return await self.get(ident)

    async def _reset_database(self, ns, inst: Instance, tpl: Template, actor: Actor, timeout: float) -> Instance:
        """Swap in a fresh clone of the instance's golden, then roll whatever
        caches state (Redis, workers holding connections)."""
        ident = inst.id
        a = ns.metadata.annotations or {}
        golden = a.get(A_GOLDEN)
        if not golden or a.get(A_BUILD):
            raise Conflict(
                f"{ident} has no golden database to reset to yet.",
                hint="Its database is still being built, or the build failed; destroy and recreate it.",
            )
        role = pgmod.instance_name(ident)
        secs = await self.pg.reset(golden, role, role)
        deadline = time.monotonic() + timeout
        for dep in tpl.database.reset_restart:
            await self.kube.restart(ident, dep)
        while tpl.database.reset_restart and time.monotonic() < deadline:
            deps = {d.metadata.name: d for d in await self.kube.deployments(ident)}
            if all(_rolled(deps.get(n)) for n in tpl.database.reset_restart):
                break
            await asyncio.sleep(2)
        await self._set(ident, **{A_TIMELINE: await self._timeline(ns, "reset_database", f"Database reset from {golden} in {secs:.1f}s ({actor.id})")})
        return await self.get(ident)

    async def destroy(self, ident: str, actor: Actor | None = None, reason: str | None = None) -> Instance:
        """`actor` None means the reaper; `reason` says why it reaped."""
        detail = {"reason": reason} if reason else {}
        async with self.audit.track(actor or REAPER, "destroy", instance=ident, detail=detail) as ev:
            ns = await self._ns(ident)
            inst = self._from_ns(ns)
            ev.template, ev.owner = inst.template, inst.owner
            # The namespace, and everything on it, is about to go: keep what
            # the instance was so its page can still say so.
            ev.detail["final"] = await self._snapshot(inst)
            if inst.state != "destroying":
                await self._set(ident, state="destroying", message=f"Destroyed by {actor.id if actor else 'the reaper'}.")
            await self._delete_dns(ns)
            if self.pg and (ns.metadata.annotations or {}).get(A_GOLDEN):
                try:
                    await self.pg.drop_instance(ident)
                except Exception:  # the reaper's sweep retries; don't keep the namespace alive for it
                    log.exception("drop database for %s", ident)
            await self.kube.delete_namespace(ident)
            inst.state = "destroying"
            return inst

    async def _snapshot(self, inst: Instance) -> dict:
        snap = inst.model_dump(
            mode="json",
            include={
                "name",
                "template",
                "profile",
                "owner",
                "created_by",
                "created_at",
                "expires_at",
                "state",
                "message",
                "hosts",
                "components_enabled",
                "timeline",
                "database",
            },
        )
        try:
            cm = await self.kube.configmap(inst.id, SPEC_CM)
            if cm and cm.data and "request.json" in cm.data:
                snap["request"] = json.loads(cm.data["request.json"])
        except Exception:  # a snapshot without the request beats no destroy
            log.warning("no stored request for %s", inst.id, exc_info=True)
        return snap

    async def _delete_dns(self, ns) -> None:
        ident = ns.metadata.name
        a = ns.metadata.annotations or {}
        records = json.loads(a.get(A_DNS) or "{}")
        for fqdn in json.loads(a.get(A_HOSTS) or "{}").values():
            await self.dns.delete(records.get(fqdn), fqdn, ident)

    async def reap(self, everything: bool = False) -> dict:
        """Delete expired instances, then sweep DNS records and databases
        nobody owns, and goldens nobody needs."""
        reaped, kept = [], 0
        names = set()
        goldens: dict[str, str | None] = {}
        for ns in await self.kube.managed_namespaces():
            names.add(ns.metadata.name)
            goldens[ns.metadata.name] = (ns.metadata.annotations or {}).get(A_GOLDEN)
            if ns.status and ns.status.phase == "Terminating":
                continue
            a = ns.metadata.annotations or {}
            expires = parse_iso(a.get(A_EXPIRES))
            created = parse_iso(a.get(A_CREATED)) or ns.metadata.creationTimestamp
            lifetime_over = created and now() - created > self.cfg.limits.td("max_lifetime") + timedelta(hours=1)
            if everything or expires is None or expires <= now() or lifetime_over:
                if everything:
                    reason = "reap-all"
                elif expires is None:
                    reason = "no expiry set"
                elif expires <= now():
                    reason = "expired"
                else:
                    reason = "past the maximum lifetime"
                try:
                    await self.destroy(ns.metadata.name, reason=reason)
                    reaped.append(ns.metadata.name)
                except Exception:
                    log.exception("reap %s", ns.metadata.name)
            else:
                kept += 1
        swept = []
        for rec in await self.dns.owned():
            owner_ns = rec.comment.removeprefix(self.cfg.dns.comment_prefix)
            if owner_ns not in names:
                try:
                    await self.dns.delete(rec.id, rec.name, owner_ns)
                    swept.append(rec.name)
                except Exception:
                    log.exception("sweep %s", rec.name)
        report = {"reaped": reaped, "kept": kept, "dns_swept": swept}
        if self.pg:
            live = {n: g for n, g in goldens.items() if n not in reaped}

            async def is_live(ident: str) -> bool:
                return bool(ident) and await self.kube.namespace(ident) is not None

            try:
                report["db"] = await self.pg.sweep(live, is_live)
            except Exception as e:
                log.exception("database sweep")
                report["db_error"] = str(e)
        return report

    async def warm(self) -> list[dict]:
        """Make sure a golden exists for each configured target, by creating
        an instance (which builds the golden if it's missing, and pulls the
        images onto the node) and destroying it once it's ready."""
        out = []
        actor = Actor(kind="token", name="mayfly-warm", via="warm")
        for target in self.cfg.warm:
            req = CreateRequest(
                template=target.template,
                name=f"warm {target.profile or 'default'}",
                profile=target.profile,
                owner=f"{SYSTEM_OWNER}warm",
                ttl="1h",
            )
            try:
                inst = await self.create(req, actor)
                d = await self.wait(inst.id, timeout=1800)
                out.append({"instance": inst.id, "state": d.instance.state, "database": d.instance.database.model_dump() if d.instance.database else None, "problems": d.problems})
                await self.destroy(inst.id, actor)
            except MayflyError as e:
                out.append({"target": target.model_dump(), "error": str(e)})
        return out

    # --- looking inside ---------------------------------------------------------

    async def logs(self, ident: str, component: str, tail: int = 200) -> str:
        await self._ns(ident)
        tail = max(1, min(tail, 2000))
        deps = {d.metadata.name: d for d in await self.kube.deployments(ident)}
        if component in deps:
            sel = deps[component].spec.selector.matchLabels or {}
        else:
            tpl_labels = {}
            inst = await self.get(ident)
            tpl = self.catalog.templates.get(inst.template)
            if tpl:
                tpl_labels = {v: k for k, v in tpl.component_labels.items()}
            if component in tpl_labels and tpl_labels[component] in deps:
                sel = deps[tpl_labels[component]].spec.selector.matchLabels or {}
            else:
                sel = {"job-name": component}
        pods = await self.kube.pods(ident, labels=sel)
        if not pods:
            names = sorted(deps) + sorted(j.metadata.name for j in await self.kube.jobs(ident))
            raise NotFound(f"No pods for {component!r} in {ident}.", hint="Components: " + ", ".join(names))
        pod = sorted(pods, key=lambda p: p.metadata.creationTimestamp or now())[-1]
        # Every container, init containers first: a failed init container is
        # usually the one with the answer, and the main container then never
        # starts.
        specs = [(c.name, True) for c in (pod.spec.initContainers or [])] + [(c.name, False) for c in pod.spec.containers]
        statuses = {s.name: s for s in (pod.status.initContainerStatuses or []) + (pod.status.containerStatuses or [])} if pod.status else {}
        parts = []
        for name, _init in specs:
            st = statuses.get(name)
            waiting = st.state.waiting if st and st.state else None
            if waiting and waiting.reason in ("PodInitializing", "ContainerCreating"):
                parts.append((name, "(not started)"))
                continue
            try:
                parts.append((name, await self.kube.logs(ident, pod.metadata.name, container=name, tail=tail)))
            except ApiError as e:
                parts.append((name, f"(no logs: {e.status.message})"))
        if len(parts) == 1:
            return parts[0][1]
        return "\n".join(f"== {name} ==\n{text.rstrip()}" for name, text in parts) + "\n"

    async def diagnose(self, ident: str, log_lines: int = 40) -> Diagnosis:
        inst = await self.get(ident, detail=True)
        problems = [f"{c.label}: {c.problem}" for c in inst.components or [] if c.problem]
        if inst.message and inst.state == "failed":
            problems.insert(0, inst.message)
        events = []
        try:
            for e in (await self.kube.events(ident))[-15:]:
                if e.type == "Warning":
                    obj = e.involvedObject
                    events.append(f"{obj.kind}/{obj.name}: {e.reason}: {e.message}")
        except Exception:
            pass
        logs = {}
        for c in inst.components or []:
            if c.problem or (c.kind == "Job" and c.detail == "failed"):
                try:
                    logs[c.name] = await self.logs(ident, c.name, tail=log_lines)
                except Exception:
                    pass
        return Diagnosis(instance=inst, problems=problems, events=events, logs=logs)

    async def wait(self, ident: str, timeout: float = 600) -> Diagnosis:
        deadline = time.monotonic() + max(1, min(timeout, 900))
        while True:
            inst = await self.get(ident)
            if inst.state in ("ready", "failed", "expired", "destroying") or time.monotonic() >= deadline:
                break
            self.wake.set()
            await asyncio.sleep(2)
        if inst.state == "ready":
            return Diagnosis(instance=await self.get(ident, detail=True))
        return await self.diagnose(ident)

    async def run(self) -> None:
        """Background loop: provisioning, and waking on demand."""
        while True:
            try:
                await self.reconcile()
            except Exception:
                log.exception("reconcile loop")
            try:
                await asyncio.wait_for(self.wake.wait(), timeout=self.cfg.reconcile_interval)
            except TimeoutError:
                pass
            self.wake.clear()


# --- helpers --------------------------------------------------------------------


def golden_key(tpl: Template, rendered: Rendered, pinned: dict, comps: list[str], env: dict) -> tuple[str, dict]:
    """Everything that decides what the golden steps put in the database.

    The steps' images (digests) and commands always count, so a change to a
    seed script or a new backend image means a new golden. Env and
    components count where the template says they do. Values are taken
    before host substitution, so the key doesn't depend on the instance.
    """
    g = tpl.database.golden
    jobs = {}
    for s in tpl.pipeline:
        if s.golden and s.job and s.name in rendered.steps:
            pod = rendered.steps[s.name]["spec"]["template"]["spec"]
            jobs[s.name] = [
                {"image": c.get("image"), "command": c.get("command"), "args": c.get("args")}
                for c in (pod.get("initContainers") or []) + (pod.get("containers") or [])
            ]
    data = {
        "template": tpl.name,
        "images": {slot: pinned[slot][1] for slot in g.images if slot in pinned},
        "components": sorted(c for c in comps if c in g.components),
        "env": {grp: {k: v for k, v in sorted(env.get(grp, {}).items()) if k not in g.ignore_env} for grp in g.env_groups},
        "jobs": jobs,
    }
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest(), data


def _present(rendered: Rendered, names: list[str]) -> bool:
    have = {o["metadata"]["name"] for o in rendered.objects if o.get("kind") == "Deployment"}
    return bool(have & set(names))


def _state_for(tpl: Template, steps: list[str], idx: int) -> str:
    if idx >= len(steps):
        return "ready"
    step = next((s for s in tpl.pipeline if s.name == steps[idx]), None)
    return step.state if step else "provisioning"


def _job_failed(job) -> bool:
    for c in (job.status.conditions or []) if job.status else []:
        if c.type == "Failed" and c.status == "True":
            return True
    return False


def _rolled(d) -> bool:
    if d is None:
        return True
    want = d.spec.replicas if d.spec.replicas is not None else 1
    st = d.status
    return bool(
        st
        and (st.observedGeneration or 0) >= (d.metadata.generation or 0)
        and (st.updatedReplicas or 0) >= want
        and (st.availableReplicas or 0) >= want
        and (st.replicas or 0) <= want
    )


def _matches(pod, selector: dict) -> bool:
    labels = pod.metadata.labels or {}
    return bool(selector) and all(labels.get(k) == v for k, v in selector.items())


def _pod_problems(pods) -> list[tuple[object, str]]:
    out = []
    for p in pods:
        for c in (p.status.containerStatuses or []) + (p.status.initContainerStatuses or []) if p.status else []:
            w = c.state.waiting if c.state else None
            if w and w.reason in BAD_WAIT:
                last = c.lastState.terminated if c.lastState else None
                why = f" (last exit: {last.reason}, code {last.exitCode})" if last else ""
                out.append((p, f"{c.name} {w.reason}{why}, {c.restartCount} restarts"))
            elif c.lastState and c.lastState.terminated and c.lastState.terminated.reason == "OOMKilled" and not c.ready:
                out.append((p, f"{c.name} was OOMKilled, {c.restartCount} restarts"))
        if p.status and p.status.phase == "Pending":
            for cond in p.status.conditions or []:
                if cond.type == "PodScheduled" and cond.status == "False" and cond.message:
                    out.append((p, f"can't be scheduled: {cond.message}"))
    return out
