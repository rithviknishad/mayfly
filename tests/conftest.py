from __future__ import annotations

import pytest

from mayfly.audit import Audit


class RecordingAudit(Audit):
    """The audit log without Postgres: keeps what would have been written."""

    def __init__(self):
        super().__init__()
        self.events = []

    async def record(self, ev):
        await super().record(ev)  # normalises detail, as the real write does
        self.events.append(ev)
        return ev


@pytest.fixture
def recorder() -> RecordingAudit:
    return RecordingAudit()
