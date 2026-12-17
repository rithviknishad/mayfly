"""The shared Postgres: one server, one database + role per instance, and
golden template databases that instances are cloned from.

Why: migrating and seeding CARE takes minutes, cloning a database that has
already been migrated and seeded takes seconds. A golden database is keyed by
everything that decides its contents (backend image digest, components, the
build Jobs, the env that matters), built once by the first instance that
needs it, and then reused by every instance with the same key.

Ownership, so instances stay isolated:
- Each instance has a LOGIN role `mf_<id>` (no superuser, no CREATEDB) that
  owns its own database. CONNECT is revoked from PUBLIC everywhere, so an
  instance can't reach another instance's database, nor a golden.
- Goldens are owned by the superuser (they're shared objects) and their
  contents by the NOLOGIN role `mayfly_golden`. A clone hands its contents to
  the instance role with REASSIGN OWNED, inside the clone only.

Every DROP goes through `_droppable`, which only accepts names Mayfly
creates, so a bug can't drop anything else on the server.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import psycopg
from psycopg import sql

from .config import DatabaseConfig
from .errors import Unavailable

log = logging.getLogger("mayfly.pg")

GOLDEN_ROLE = "mayfly_golden"
_INSTANCE = re.compile(r"^mf_[a-z0-9_]{1,60}$")
_BUILD_ROLE = re.compile(r"^mf_[a-z0-9_]{1,58}_b$")
_GOLDEN = re.compile(r"^golden_[a-z0-9_]{1,40}_[0-9a-f]{12}$")
_BUILD = re.compile(r"^golden_[a-z0-9_]{1,40}_[0-9a-f]{12}_b[a-z0-9]{6}$")
_NEW = re.compile(r"^mf_[a-z0-9_]{1,60}_n$")


def instance_name(ident: str) -> str:
    """mf-care-login-k3x9 -> mf_care_login_k3x9 (database and role)."""
    name = ident.replace("-", "_")
    if not _INSTANCE.match(name):
        raise ValueError(f"not an instance id: {ident}")
    return name


def build_role_name(ident: str) -> str:
    """The role golden steps run as. It never owns a database, so handing
    everything it created to the golden role (REASSIGN OWNED, which also
    moves databases a role owns) can't take anything else with it."""
    return f"{instance_name(ident)}_b"


def ident_of(name: str) -> str:
    """mf_care_login_k3x9[_n|_b] -> mf-care-login-k3x9 (ids never contain _)."""
    for suffix in ("_n", "_b"):
        if name.endswith(suffix) and re.search(r"_[a-z0-9]{4}" + suffix + "$", name):
            name = name[: -len(suffix)]
    return name.replace("_", "-")


def golden_name(template: str, key: str) -> str:
    return f"golden_{re.sub(r'[^a-z0-9]+', '_', template.lower())}_{key[:12]}"


def build_name(golden: str) -> str:
    return f"{golden}_b{secrets.token_hex(3)}"


def _droppable(name: str) -> bool:
    return bool(_INSTANCE.match(name) or _GOLDEN.match(name) or _BUILD.match(name) or _NEW.match(name))


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass
class Golden:
    name: str
    meta: dict

    @property
    def template(self) -> str:
        return self.meta.get("template", "")

    @property
    def created(self) -> datetime:
        return datetime.fromisoformat((self.meta.get("created") or "1970-01-01T00:00:00Z").replace("Z", "+00:00"))

    @property
    def last_used(self) -> datetime:
        return datetime.fromisoformat((self.meta.get("last_used") or self.meta.get("created") or "1970-01-01T00:00:00Z").replace("Z", "+00:00"))


class Pg:
    def __init__(self, cfg: DatabaseConfig, password: str):
        self.cfg = cfg
        self.password = password
        self._ready = False

    def url(self, role: str, password: str, db: str) -> str:
        return f"postgres://{role}:{password}@{self.cfg.host}:{self.cfg.port}/{db}"

    async def _conn(self, db: str = "postgres") -> psycopg.AsyncConnection:
        try:
            return await psycopg.AsyncConnection.connect(
                host=self.cfg.host,
                port=self.cfg.port,
                user=self.cfg.admin_user,
                password=self.password,
                dbname=db,
                autocommit=True,
                connect_timeout=10,
            )
        except psycopg.OperationalError as e:
            raise Unavailable(f"Can't reach the shared Postgres: {str(e).strip().splitlines()[0]}")

    async def _exec(self, *stmts, db: str = "postgres") -> None:
        async with await self._conn(db) as c:
            for s in stmts:
                await c.execute(s)

    async def _exists(self, db: str) -> bool:
        async with await self._conn() as c:
            cur = await c.execute("SELECT 1 FROM pg_database WHERE datname = %s", (db,))
            return await cur.fetchone() is not None

    async def setup(self) -> None:
        """Idempotent: the role that owns golden contents."""
        if self._ready:
            return
        async with await self._conn() as c:
            cur = await c.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (GOLDEN_ROLE,))
            if await cur.fetchone() is None:
                try:
                    await c.execute(sql.SQL("CREATE ROLE {} NOLOGIN").format(sql.Identifier(GOLDEN_ROLE)))
                except psycopg.errors.DuplicateObject:
                    pass
        self._ready = True

    async def ping(self) -> None:
        async with await self._conn() as c:
            await c.execute("SELECT 1")

    async def golden_exists(self, golden: str) -> bool:
        return await self._exists(golden)

    async def ensure_role(self, role: str, password: str) -> None:
        if not (_INSTANCE.match(role) or _BUILD_ROLE.match(role)):
            raise ValueError(f"refusing role name {role}")
        r, pw = sql.Identifier(role), sql.Literal(password)
        async with await self._conn() as c:
            cur = await c.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,))
            if await cur.fetchone():
                await c.execute(sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(r, pw))
            else:
                await c.execute(
                    sql.SQL(
                        "CREATE ROLE {} LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION CONNECTION LIMIT 64"
                    ).format(r, pw)
                )

    async def _databases_owned_by(self, role: str) -> list[str]:
        async with await self._conn() as c:
            cur = await c.execute(
                "SELECT datname FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba WHERE r.rolname = %s", (role,)
            )
            return [row[0] for row in await cur.fetchall()]

    async def _reassign(self, db: str, old: str, new: str) -> None:
        """REASSIGN OWNED inside `db`, refusing if `old` owns any database:
        REASSIGN would hand those over too, whichever database it runs in."""
        owned = await self._databases_owned_by(old)
        if owned:
            raise RuntimeError(f"refusing to reassign from {old}: it owns databases {owned}")
        await self._exec(sql.SQL("REASSIGN OWNED BY {} TO {}").format(sql.Identifier(old), sql.Identifier(new)), db=db)

    async def _comment(self, db: str, meta: dict) -> None:
        await self._exec(sql.SQL("COMMENT ON DATABASE {} IS {}").format(sql.Identifier(db), sql.Literal(json.dumps(meta, sort_keys=True))))

    async def _meta(self, c: psycopg.AsyncConnection, db: str) -> dict:
        cur = await c.execute("SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = %s", (db,))
        row = await cur.fetchone()
        try:
            return json.loads(row[0]) if row and row[0] else {}
        except ValueError:
            return {}

    # --- building a golden ------------------------------------------------------

    async def prepare_build(self, build: str, role: str, meta: dict) -> None:
        """An empty database the instance's build Jobs fill (migrate, seed)."""
        b, r = sql.Identifier(build), sql.Identifier(role)
        if not await self._exists(build):
            await self._exec(sql.SQL("CREATE DATABASE {}").format(b))
        await self._exec(
            sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(b),
            sql.SQL("GRANT CONNECT, CREATE, TEMPORARY ON DATABASE {} TO {}").format(b, r),
        )
        await self._exec(sql.SQL("GRANT ALL ON SCHEMA public TO {}").format(r), db=build)
        await self._comment(build, {**meta, "kind": "build", "created": _now()})

    async def publish(self, build: str, golden: str, role: str) -> bool:
        """Turn a finished build into the golden. False if another instance
        published the same golden first (then ours is dropped)."""
        await self.setup()
        b, g, r = sql.Identifier(build), sql.Identifier(golden), sql.Identifier(role)
        async with await self._conn() as c:
            meta = await self._meta(c, build)
            await c.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()", (build,))
        # Contents move to the golden role (inside the build only; the build
        # role owns no database, which _reassign checks).
        await self._reassign(build, role, GOLDEN_ROLE)
        await self._exec(sql.SQL("REVOKE ALL ON SCHEMA public FROM {}").format(r), db=build)
        await self._exec(sql.SQL("REVOKE ALL ON DATABASE {} FROM {}").format(b, r))
        if await self._exists(golden):
            await self.drop(build)
            await self._drop_role(role)
            return False
        try:
            await self._exec(sql.SQL("ALTER DATABASE {} RENAME TO {}").format(b, g))
        except psycopg.errors.DuplicateDatabase:
            await self.drop(build)
            await self._drop_role(role)
            return False
        # A template that nobody can connect to can't drift, and CREATE
        # DATABASE ... TEMPLATE needs it idle anyway.
        await self._exec(sql.SQL("ALTER DATABASE {} WITH IS_TEMPLATE true ALLOW_CONNECTIONS false").format(g))
        meta.update({"kind": "golden", "created": _now(), "last_used": _now()})
        meta.pop("instance", None)
        await self._comment(golden, meta)
        await self._drop_role(role)
        return True

    # --- instance databases -------------------------------------------------------

    async def clone(self, golden: str, db: str, role: str) -> float:
        """Create the instance database from a golden. Returns seconds taken."""
        start = datetime.now(UTC)
        await self._clone_into(golden, db, role)
        async with await self._conn() as c:
            meta = await self._meta(c, golden)
        if meta:
            meta["last_used"] = _now()
            meta["clones"] = int(meta.get("clones", 0)) + 1
            await self._comment(golden, meta)
        return (datetime.now(UTC) - start).total_seconds()

    async def _clone_into(self, golden: str, db: str, role: str) -> None:
        await self.setup()
        d, g, r = sql.Identifier(db), sql.Identifier(golden), sql.Identifier(role)
        if await self._exists(db):
            await self.drop(db)  # a half-finished earlier attempt
        await self._exec(sql.SQL("CREATE DATABASE {} TEMPLATE {} OWNER {}").format(d, g, r))
        await self._exec(
            sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(d),
            sql.SQL("GRANT ALL ON DATABASE {} TO {}").format(d, r),
        )
        await self._reassign(db, GOLDEN_ROLE, role)

    async def reset(self, golden: str, db: str, role: str) -> float:
        """Swap the instance database for a fresh clone. The old one is only
        dropped once the new one exists, so a failed reset loses nothing."""
        start = datetime.now(UTC)
        if not await self._exists(golden):
            raise Unavailable(f"The template database {golden} is gone, so there's nothing to reset to.")
        new = f"{db}_n"
        await self._clone_into(golden, new, role)
        await self._exec(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(db)))
        await self._exec(sql.SQL("ALTER DATABASE {} RENAME TO {}").format(sql.Identifier(new), sql.Identifier(db)))
        return (datetime.now(UTC) - start).total_seconds()

    async def drop(self, db: str) -> None:
        if not _droppable(db):
            raise ValueError(f"refusing to drop database {db}")
        if _GOLDEN.match(db) and await self._exists(db):
            # Postgres won't drop a database marked as a template.
            await self._exec(sql.SQL("ALTER DATABASE {} WITH IS_TEMPLATE false").format(sql.Identifier(db)))
        await self._exec(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(db)))

    async def drop_instance(self, ident: str) -> None:
        name = instance_name(ident)
        async with await self._conn() as c:
            cur = await c.execute("SELECT datname FROM pg_database WHERE datname LIKE 'golden\\_%%\\_b%%'")
            builds = [row[0] for row in await cur.fetchall()]
            mine = [b for b in builds if (await self._meta(c, b)).get("instance") == ident]
        for db in [*mine, name, f"{name}_n"]:
            await self.drop(db)
        await self._drop_role(f"{name}_b")
        await self._drop_role(name)

    async def _drop_role(self, role: str) -> None:
        if not (_INSTANCE.match(role) or _BUILD_ROLE.match(role)):
            raise ValueError(f"refusing to drop role {role}")
        async with await self._conn() as c:
            cur = await c.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,))
            if await cur.fetchone() is None:
                return
            await c.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)))
            await c.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))

    # --- housekeeping -------------------------------------------------------------

    async def goldens(self) -> list[Golden]:
        async with await self._conn() as c:
            cur = await c.execute("SELECT datname FROM pg_database WHERE datname LIKE 'golden\\_%%'")
            names = [r[0] for r in await cur.fetchall()]
            return [Golden(n, await self._meta(c, n)) for n in names if _GOLDEN.match(n)]

    async def sweep(self, live: dict[str, str | None], is_live) -> dict:
        """Drop what no live instance needs.

        `live` maps instance id -> the golden it was cloned from. `is_live`
        (async, id -> bool) is asked again right before each drop: create
        makes the namespace before the database, so a database whose
        namespace exists at that moment is never dropped, even if it appeared
        after `live` was listed.
        """
        dropped: list[str] = []
        async with await self._conn() as c:
            cur = await c.execute("SELECT datname FROM pg_database")
            dbs = [r[0] for r in await cur.fetchall()]
            cur = await c.execute("SELECT rolname FROM pg_roles WHERE rolname LIKE 'mf\\_%%'")
            roles = [r[0] for r in await cur.fetchall()]
            metas = {d: await self._meta(c, d) for d in dbs if _BUILD.match(d)}

        async def gone(ident: str) -> bool:
            return ident not in live and not await is_live(ident)

        # Builds whose instance is gone, or that never finished. First, so
        # their grants don't keep roles alive.
        for d, meta in metas.items():
            created = datetime.fromisoformat((meta.get("created") or "1970-01-01T00:00:00Z").replace("Z", "+00:00"))
            stale = datetime.now(UTC) - created > timedelta(hours=3)
            if stale or await gone(meta.get("instance") or ""):
                await self.drop(d)
                dropped.append(d)
        # Instance databases, then roles, whose instance is gone.
        for d in dbs:
            if (_INSTANCE.match(d) or _NEW.match(d)) and await gone(ident_of(d)):
                await self.drop(d)
                dropped.append(d)
        for r in roles:
            if (_INSTANCE.match(r) or _BUILD_ROLE.match(r)) and await gone(ident_of(r)):
                await self._drop_role(r)
                dropped.append(f"role {r}")
        # Goldens: keep the newest few per template and any a live instance
        # resets to; drop the rest once unused for a while.
        referenced = {g for g in live.values() if g}
        by_tpl: dict[str, list[Golden]] = {}
        for g in await self.goldens():
            by_tpl.setdefault(g.template, []).append(g)
        max_age = timedelta(hours=self.cfg.golden_max_age_hours)
        for gs in by_tpl.values():
            gs.sort(key=lambda g: g.created, reverse=True)
            for g in gs[self.cfg.keep_goldens :]:
                if g.name in referenced or datetime.now(UTC) - g.last_used < max_age:
                    continue
                await self.drop(g.name)
                dropped.append(g.name)
        return {"dropped": dropped}
