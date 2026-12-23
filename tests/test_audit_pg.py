"""The audit log against a real Postgres (same setup as test_pg.py):

    docker run -d --rm -p 55432:5432 -e POSTGRES_PASSWORD=pw postgres:17-alpine
    MAYFLY_TEST_PG=127.0.0.1:55432 MAYFLY_TEST_PG_PASSWORD=pw uv run pytest tests/test_audit_pg.py
"""

from __future__ import annotations

import asyncio
import os
import secrets

import psycopg
import pytest

from mayfly import pg as pgmod
from mayfly.audit import Audit, event_for
from mayfly.config import DatabaseConfig
from mayfly.models import Actor

pytestmark = pytest.mark.skipif(not os.environ.get("MAYFLY_TEST_PG"), reason="needs MAYFLY_TEST_PG")


@pytest.fixture
async def audit():
    host, port = os.environ["MAYFLY_TEST_PG"].split(":")
    pg = pgmod.Pg(DatabaseConfig(host=host, port=int(port)), os.environ["MAYFLY_TEST_PG_PASSWORD"])
    a = Audit(pg, f"audit_test_{secrets.token_hex(4)}")
    yield a
    async with await pg._conn() as c:
        await c.execute(f'DROP DATABASE IF EXISTS "{a.db}" WITH (FORCE)')


async def test_record_and_query(audit):
    me = Actor(kind="github", name="rithviknishad", via="portal")
    agent = Actor(kind="token", name="ci runner", via="mcp", token_id="abcd1234", token_creator="github:rithviknishad")
    other = Actor(kind="github", name="someone", via="portal")
    async with audit.track(agent, "create", template="care", detail={"request": {"name": "a"}}) as ev:
        ev.instance, ev.owner = "mf-care-a-aaaa", "care_fe@feat/x"
    with pytest.raises(RuntimeError):
        async with audit.track(me, "extend", instance="mf-care-a-aaaa", detail={"ttl": "1h"}):
            raise RuntimeError("boom")
    async with audit.track(other, "destroy", instance="mf-care-b-bbbb"):
        pass

    newest = await audit.query()
    assert [e.action for e in newest] == ["destroy", "extend", "create"]
    assert newest[0].id > newest[1].id > newest[2].id and newest[0].at is not None
    created = newest[2]
    assert created.detail["request"] == {"name": "a"} and created.token_creator == "github:rithviknishad"
    assert newest[1].ok is False and newest[1].message == "RuntimeError: boom"

    # A person's history includes what their tokens did.
    assert [e.action for e in await audit.query(who="github:rithviknishad")] == ["extend", "create"]
    assert [e.action for e in await audit.query(instance="mf-care-a-aaaa", oldest_first=True)] == ["create", "extend"]
    assert [e.action for e in await audit.query(failed=True)] == ["extend"]
    assert [e.action for e in await audit.query(before=newest[0].id, limit=1)] == ["extend"]
    assert [e.action for e in await audit.query(via="mcp")] == ["create"]
    facets = await audit.facets()
    assert facets["who"] == ["github:rithviknishad", "github:someone", "token:ci runner"]
    assert facets["action"] == ["create", "destroy", "extend"] and facets["via"] == ["mcp", "portal"]


async def test_history_cannot_be_rewritten(audit):
    async with audit.track(Actor(kind="mayfly", name="reaper"), "destroy", instance="mf-care-a-aaaa"):
        pass
    async with await audit.pg._conn(audit.db) as c:
        for stmt in ("UPDATE events SET ok = false", "DELETE FROM events", "TRUNCATE events"):
            with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
                await c.execute(stmt)
    assert len(await audit.query()) == 1


async def test_instance_roles_cannot_reach_it(audit):
    await audit.query()  # sets up the database
    role, password = "mf_care_probe_zz99", secrets.token_hex(12)
    await audit.pg.ensure_role(role, password)
    try:
        with pytest.raises(psycopg.OperationalError, match="permission denied"):
            await psycopg.AsyncConnection.connect(
                host=audit.pg.cfg.host, port=audit.pg.cfg.port, user=role, password=password, dbname=audit.db
            )
    finally:
        await audit.pg._drop_role(role)


async def test_setup_is_safe_to_race(audit):
    """The server and the reaper both set up a fresh database."""
    twin = Audit(audit.pg, audit.db)
    await asyncio.gather(audit._setup(), twin._setup(), Audit(audit.pg, audit.db)._setup())
    ev = await twin.record(event_for(None, "extend"))
    assert ev.id is not None and ev.actor == "mayfly:unknown"


async def test_unreachable_postgres_never_fails_the_request(caplog):
    dead = Audit(pgmod.Pg(DatabaseConfig(host="127.0.0.1", port=1), "x"))
    async with dead.track(Actor(kind="github", name="rithviknishad"), "extend", instance="mf-care-a-aaaa") as ev:
        pass
    assert ev.id is None
    assert "audit-unsaved" in caplog.text and "mf-care-a-aaaa" in caplog.text
