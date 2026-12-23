"""The audit log: who asked Mayfly for what, through which door, and how it went.

Everything else Mayfly knows lives on instance namespaces and dies with them.
This doesn't. It is one table, `events`, in Mayfly's own database (`mayfly`
by default) on the shared Postgres, written by the server and the reaper for
every change: create, extend, reset and other actions, destroy (by a person,
an agent or the reaper), and minting or revoking tokens. Failed and refused
requests are recorded too. Reads (list, get, logs, wait) aren't.

Kept forever on purpose: nothing prunes it, and a trigger refuses UPDATE,
DELETE and TRUNCATE so no code path can rewrite it. CONNECT on the database
is revoked from PUBLIC, so instance roles on the same server can't reach it.

Recording never fails the request it records. If Postgres is unreachable the
event goes to the log as one JSON line marked `audit-unsaved`, which
VictoriaLogs keeps for 30 days.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime

from psycopg import sql
from psycopg.types.json import Jsonb

from .errors import MayflyError
from .models import Actor, AuditEvent

log = logging.getLogger("mayfly.audit")

PAGE = 100
_COLUMNS = ("id", "at", "actor", "via", "token_id", "token_creator", "action", "instance", "template", "owner", "ok", "message", "detail")

# Additive only: new columns go in as ALTER TABLE ... ADD COLUMN IF NOT EXISTS
# so a rollback to an older image still reads the table.
SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at            timestamptz NOT NULL DEFAULT now(),
    actor         text NOT NULL,
    via           text,
    token_id      text,
    token_creator text,
    action        text NOT NULL,
    instance      text,
    template      text,
    owner         text,
    ok            boolean NOT NULL,
    message       text,
    detail        jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS events_instance ON events (instance, id);
CREATE INDEX IF NOT EXISTS events_actor ON events (actor, id);
CREATE INDEX IF NOT EXISTS events_token_creator ON events (token_creator, id);
CREATE OR REPLACE FUNCTION events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'the Mayfly audit log is append-only';
END
$$;
CREATE OR REPLACE TRIGGER events_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON events
    FOR EACH STATEMENT EXECUTE FUNCTION events_append_only();
"""


def event_for(actor: Actor | None, action: str, **fields) -> AuditEvent:
    a = actor or Actor(kind="mayfly", name="unknown")
    return AuditEvent(
        at=datetime.now(UTC),
        actor=a.id,
        via=a.via,
        token_id=a.token_id,
        token_creator=a.token_creator,
        action=action[:80],  # REST takes the action name from the path
        **fields,
    )


class Audit:
    """The log. With no shared Postgres configured (local development) it
    only writes log lines and reads come back empty."""

    def __init__(self, pg=None, db: str = "mayfly"):
        self.pg = pg
        self.db = db
        self._ready = False
        self._lock = asyncio.Lock()

    @property
    def enabled(self) -> bool:
        return self.pg is not None

    async def _setup(self) -> None:
        """Idempotent; the server and the reaper may race on a fresh server."""
        if self._ready:
            return
        async with self._lock:
            if self._ready:
                return
            d = sql.Identifier(self.db)
            async with await self.pg._conn() as c:
                # Racing CREATE DATABASE, REVOKE or CREATE TABLE fail with
                # catalog errors ("tuple concurrently updated"), so the whole
                # setup holds one lock. Session-level: CREATE DATABASE can't
                # run in a transaction. Closing the connection releases it.
                await c.execute("SELECT pg_advisory_lock(hashtext('mayfly-audit-setup'))")
                cur = await c.execute("SELECT 1 FROM pg_database WHERE datname = %s", (self.db,))
                if await cur.fetchone() is None:
                    await c.execute(sql.SQL("CREATE DATABASE {}").format(d))
                await c.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(d))
                async with await self.pg._conn(self.db) as s:
                    await s.execute(SCHEMA)
            self._ready = True

    # --- writing ----------------------------------------------------------------

    async def record(self, ev: AuditEvent) -> AuditEvent:
        ev.detail = json.loads(json.dumps(ev.detail, default=str))
        if not self.enabled:
            log.info("audit %s", ev.model_dump_json(exclude_none=True))
            return ev
        try:
            await self._setup()
            async with await self.pg._conn(self.db) as c:
                cur = await c.execute(
                    "INSERT INTO events (at, actor, via, token_id, token_creator, action, instance, template, owner, ok, message, detail)"
                    " VALUES (coalesce(%s, now()), %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id, at",
                    (
                        ev.at,
                        ev.actor,
                        ev.via,
                        ev.token_id,
                        ev.token_creator,
                        ev.action,
                        ev.instance,
                        ev.template,
                        ev.owner,
                        ev.ok,
                        ev.message,
                        Jsonb(ev.detail),
                    ),
                )
                ev.id, ev.at = await cur.fetchone()
            log.info("audit #%s %s %s %s %s", ev.id, ev.actor, ev.action, ev.instance or "-", "ok" if ev.ok else "failed")
        except Exception:
            log.exception("audit-unsaved %s", ev.model_dump_json(exclude_none=True))
        return ev

    @contextlib.asynccontextmanager
    async def track(self, actor: Actor | None, action: str, **fields) -> AsyncIterator[AuditEvent]:
        """Record `action` once the block finishes, failed if it raises.

        The block fills in what it learns (`ev.instance`, `ev.detail[...]`).
        Exceptions pass through untouched.
        """
        ev = event_for(actor, action, **fields)
        start = time.monotonic()

        def took() -> None:
            ev.detail["seconds"] = round(time.monotonic() - start, 1)

        try:
            yield ev
        except MayflyError as e:
            ev.ok, ev.message = False, e.message
            took()
            await self.record(ev)
            raise
        except asyncio.CancelledError:
            ev.ok, ev.message = False, "Cancelled before it finished (the caller went away)."
            took()
            await asyncio.shield(self.record(ev))
            raise
        except Exception as e:
            ev.ok, ev.message = False, f"{type(e).__name__}: {e}"[:500]
            took()
            await self.record(ev)
            raise
        took()
        await self.record(ev)

    # --- reading ----------------------------------------------------------------

    async def query(
        self,
        *,
        who: str | None = None,
        instance: str | None = None,
        action: str | None = None,
        via: str | None = None,
        failed: bool = False,
        before: int | None = None,
        limit: int = PAGE,
        oldest_first: bool = False,
    ) -> list[AuditEvent]:
        """Newest first. `who` is an actor id; for a GitHub login it also
        matches what that person's tokens did."""
        if not self.enabled:
            return []
        await self._setup()
        where, args = [], []
        if who:
            where.append("(actor = %s OR token_creator = %s)")
            args += [who, who]
        for col, value in (("instance", instance), ("action", action), ("via", via)):
            if value:
                where.append(f"{col} = %s")
                args.append(value)
        if failed:
            where.append("NOT ok")
        if before:
            where.append("id < %s")
            args.append(before)
        q = f"SELECT {', '.join(_COLUMNS)} FROM events"
        if where:
            q += " WHERE " + " AND ".join(where)
        q += f" ORDER BY id {'ASC' if oldest_first else 'DESC'} LIMIT %s"
        args.append(max(1, min(limit, 1000)))
        async with await self.pg._conn(self.db) as c:
            cur = await c.execute(q, args)
            rows = await cur.fetchall()
        return [AuditEvent(**dict(zip(_COLUMNS, r))) for r in rows]

    async def facets(self) -> dict[str, list[str]]:
        """Values for the history page's filters."""
        if not self.enabled:
            return {"who": [], "action": [], "via": []}
        await self._setup()
        async with await self.pg._conn(self.db) as c:
            cur = await c.execute(
                "SELECT actor FROM events UNION SELECT token_creator FROM events WHERE token_creator IS NOT NULL ORDER BY 1"
            )
            who = [r[0] for r in await cur.fetchall()]
            cur = await c.execute("SELECT DISTINCT action FROM events ORDER BY 1")
            actions = [r[0] for r in await cur.fetchall()]
            cur = await c.execute("SELECT DISTINCT via FROM events WHERE via IS NOT NULL ORDER BY 1")
            vias = [r[0] for r in await cur.fetchall()]
        return {"who": who, "action": actions, "via": vias}
