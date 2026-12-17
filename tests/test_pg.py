"""The shared-Postgres layer against a real server.

Runs only when MAYFLY_TEST_PG (host:port, superuser postgres) and
MAYFLY_TEST_PG_PASSWORD are set, e.g. against a throwaway container:

    docker run -d --rm -p 55432:5432 -e POSTGRES_PASSWORD=pw postgres:17-alpine
    MAYFLY_TEST_PG=127.0.0.1:55432 MAYFLY_TEST_PG_PASSWORD=pw uv run pytest tests/test_pg.py
"""

from __future__ import annotations

import os

import psycopg
import pytest

from mayfly import pg as pgmod
from mayfly.config import DatabaseConfig

pytestmark = pytest.mark.skipif(not os.environ.get("MAYFLY_TEST_PG"), reason="needs MAYFLY_TEST_PG")


@pytest.fixture
def pg():
    host, port = os.environ["MAYFLY_TEST_PG"].split(":")
    return pgmod.Pg(DatabaseConfig(host=host, port=int(port)), os.environ["MAYFLY_TEST_PG_PASSWORD"])


async def q(pg, sql_, db="postgres", user=None, password=None):
    conn = await psycopg.AsyncConnection.connect(
        host=pg.cfg.host, port=pg.cfg.port, user=user or "postgres", password=password or pg.password, dbname=db, autocommit=True
    )
    async with conn:
        cur = await conn.execute(sql_)
        return await cur.fetchall() if cur.description else None


async def test_build_publish_clone_reset_drop(pg):
    golden = pgmod.golden_name("care", "a1" * 6)
    a, b = "mf-care-a-aaaa", "mf-care-b-bbbb"
    ra, rb = pgmod.instance_name(a), pgmod.instance_name(b)
    await pg.ensure_role(ra, "pw-a")
    await pg.ensure_role(rb, "pw-b")
    # Cold: instance a builds the golden as its (non-superuser) build role.
    ba = pgmod.build_role_name(a)
    await pg.ensure_role(ba, "pw-ab")
    build = pgmod.build_name(golden)
    await pg.prepare_build(build, ba, {"template": "care", "instance": a})
    await q(pg, "CREATE EXTENSION pg_trgm; CREATE TABLE patient (id int primary key, name text); INSERT INTO patient VALUES (1, 'seed')", db=build, user=ba, password="pw-ab")
    assert await pg.publish(build, golden, ba) is True
    assert not await q(pg, f"SELECT 1 FROM pg_roles WHERE rolname = '{ba}'")  # build role gone
    assert await pg.golden_exists(golden)
    await pg.clone(golden, ra, ra)
    # Warm: instance b clones it, and owns what it got.
    await pg.clone(golden, rb, rb)
    assert await q(pg, "SELECT name FROM patient", db=rb, user=rb, password="pw-b") == [("seed",)]
    await q(pg, "ALTER TABLE patient ADD COLUMN age int; INSERT INTO patient VALUES (2, 'b', 40)", db=rb, user=rb, password="pw-b")
    # Isolation: b can't connect to a's database or the golden.
    for other in (ra, golden):
        with pytest.raises(psycopg.OperationalError):
            await q(pg, "SELECT 1", db=other, user=rb, password="pw-b")
    # Reset puts b back to the golden's contents.
    await pg.reset(golden, rb, rb)
    assert await q(pg, "SELECT id, name FROM patient", db=rb, user=rb, password="pw-b") == [(1, "seed")]
    # A second publish of the same key loses gracefully, and touches nothing
    # of b's.
    bb = pgmod.build_role_name(b)
    await pg.ensure_role(bb, "pw-bb")
    build2 = pgmod.build_name(golden)
    await pg.prepare_build(build2, bb, {"template": "care", "instance": b})
    assert await pg.publish(build2, golden, bb) is False
    assert not await q(pg, f"SELECT 1 FROM pg_database WHERE datname = '{build2}'")
    assert await q(pg, f"SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = '{rb}'") == [(rb,)]
    # The guard: REASSIGN from a role that owns a database is refused.
    with pytest.raises(RuntimeError, match="owns databases"):
        await pg._reassign(rb, rb, pgmod.GOLDEN_ROLE)
    # Destroying a leaves b and the golden alone.
    await pg.drop_instance(a)
    assert not await q(pg, f"SELECT 1 FROM pg_roles WHERE rolname = '{ra}'")
    assert await pg.golden_exists(golden)
    assert await q(pg, "SELECT count(*) FROM patient", db=rb, user=rb, password="pw-b") == [(1,)]
    await pg.drop_instance(b)


async def test_reset_without_golden_loses_nothing(pg):
    ident = "mf-care-c-cccc"
    r, br = pgmod.instance_name(ident), pgmod.build_role_name(ident)
    await pg.ensure_role(r, "pw-c")
    await pg.ensure_role(br, "pw-cb")
    golden = pgmod.golden_name("care", "c3" * 6)
    build = pgmod.build_name(golden)
    await pg.prepare_build(build, br, {"template": "care", "instance": ident})
    await q(pg, "CREATE TABLE t (x int); INSERT INTO t VALUES (1)", db=build, user=br, password="pw-cb")
    await pg.publish(build, golden, br)
    await pg.clone(golden, r, r)
    await q(pg, "INSERT INTO t VALUES (2)", db=r, user=r, password="pw-c")
    from mayfly.errors import Unavailable

    with pytest.raises(Unavailable):
        await pg.reset(pgmod.golden_name("care", "ff" * 6), r, r)
    assert await q(pg, "SELECT count(*) FROM t", db=r, user=r, password="pw-c") == [(2,)]
    await pg.drop_instance(ident)
    await pg.drop(golden)


async def test_sweep_keeps_live_and_recent(pg):
    live_id, dead_id = "mf-care-l-llll", "mf-care-d-dddd"
    for ident in (live_id, dead_id):
        r = pgmod.instance_name(ident)
        await pg.ensure_role(r, "pw")
        await q(pg, f'CREATE DATABASE "{r}" OWNER "{r}"')
    stray = pgmod.build_name(pgmod.golden_name("care", "d4" * 6))
    await pg.ensure_role(pgmod.build_role_name(dead_id), "pw")
    await pg.prepare_build(stray, pgmod.build_role_name(dead_id), {"template": "care", "instance": dead_id})

    async def is_live(i):
        return i == live_id

    report = await pg.sweep({live_id: None}, is_live)
    names = {r[0] for r in await q(pg, "SELECT datname FROM pg_database")}
    assert pgmod.instance_name(live_id) in names
    assert pgmod.instance_name(dead_id) not in names and stray not in names
    assert f"role {pgmod.instance_name(dead_id)}" in report["dropped"]
    assert f"role {pgmod.build_role_name(dead_id)}" in report["dropped"]
    await pg.drop_instance(live_id)
