from __future__ import annotations

import base64
from types import SimpleNamespace

import pytest

from mayfly.auth import TokenStore, allowed_login, bearer
from mayfly.config import Config
from mayfly.errors import InvalidSpec
from mayfly.models import Actor


class FakeKube:
    def __init__(self):
        self.secrets: dict[str, dict] = {}

    async def create_secret(self, obj):
        data = {k: base64.b64encode(v.encode()).decode() for k, v in obj["stringData"].items()}
        m = obj["metadata"]
        self.secrets[m["name"]] = SimpleNamespace(
            metadata=SimpleNamespace(name=m["name"], labels=m["labels"], annotations=m["annotations"]), data=data
        )

    async def own_secret(self, ns, name):
        return self.secrets.get(name)

    async def own_secrets(self, ns, labels):
        return list(self.secrets.values())

    async def delete_secret(self, ns, name):
        self.secrets.pop(name, None)


@pytest.fixture
def store(monkeypatch, recorder):
    monkeypatch.setenv("MAYFLY_BOOTSTRAP_TOKEN", "boot-" + "x" * 30)
    return TokenStore(Config(), FakeKube(), recorder)


async def test_bootstrap_and_personal_tokens(store):
    assert (await store.verify("boot-" + "x" * 30)) == Actor(kind="token", name="bootstrap")
    assert await store.verify("boot-wrong") is None
    assert await store.verify(None) is None
    token, info = await store.create("avocado agents", Actor(kind="github", name="rithviknishad"))
    assert token.startswith("mft_")
    assert (await store.verify(token)).name == "avocado agents"
    assert await store.verify(token[:-2] + "zz") is None
    assert [t.name for t in await store.list()] == ["avocado agents"]
    # Only the hash is stored.
    stored = next(iter(store.kube.secrets.values())).data["sha256"]
    assert token not in base64.b64decode(stored).decode()
    await store.revoke(info.id, Actor(kind="github", name="rithviknishad", via="portal"))
    assert await store.verify(token) is None


async def test_token_actor_names_its_minter_and_both_ends_are_audited(store, recorder):
    me = Actor(kind="github", name="rithviknishad", via="portal")
    token, info = await store.create("ci runner", me)
    agent = await store.verify(token)
    # Who is behind an agent's request, even after the token is revoked.
    assert agent.id == "token:ci runner"
    assert (agent.token_id, agent.token_creator) == (info.id, "github:rithviknishad")
    await store.revoke(info.id, me)
    with pytest.raises(InvalidSpec):
        await store.create("bad\nname", me)
    made, revoked, refused = recorder.events
    assert (made.action, made.actor, made.via, made.ok) == ("token.create", "github:rithviknishad", "portal", True)
    assert made.detail["name"] == "ci runner" and made.detail["token_id"] == info.id
    assert token not in str(made.model_dump())  # never the token itself
    assert revoked.action == "token.revoke" and revoked.detail["name"] == "ci runner"
    assert revoked.detail["created_by"] == "github:rithviknishad"
    assert refused.action == "token.create" and not refused.ok and "Token names" in refused.message


def test_allowlist_and_bearer():
    cfg = Config.model_validate({"auth": {"github_allowlist": ["RithvikNishad"]}})
    assert allowed_login(cfg, "rithviknishad")
    assert not allowed_login(cfg, "someone-else")
    assert not allowed_login(cfg, None)
    assert bearer({"authorization": "Bearer abc"}) == "abc"
    assert bearer({}) is None
