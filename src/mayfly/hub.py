"""Change notifications for the portal's live updates.

One watch on managed namespaces fans out to every open browser tab over
server-sent events. The reconciler writes state into namespace annotations,
so a namespace event covers state, step, expiry and deletion changes.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging

from .kube import Kube

log = logging.getLogger("mayfly.hub")


class Hub:
    def __init__(self, kube: Kube):
        self.kube = kube
        self._subs: set[asyncio.Queue] = set()

    @contextlib.contextmanager
    def subscribe(self):
        q: asyncio.Queue = asyncio.Queue(maxsize=50)
        self._subs.add(q)
        try:
            yield q
        finally:
            self._subs.discard(q)

    def publish(self, ident: str) -> None:
        for q in list(self._subs):
            with contextlib.suppress(asyncio.QueueFull):
                q.put_nowait(ident)

    async def run(self) -> None:
        while True:
            try:
                async for _event, ns in self.kube.watch_namespaces():
                    self.publish(ns.metadata.name)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # watch expired or API blip: resume
                log.info("namespace watch restarting: %s", e)
                await asyncio.sleep(2)
