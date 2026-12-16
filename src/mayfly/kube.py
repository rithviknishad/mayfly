"""The Kubernetes calls Mayfly makes, in one place.

Mayfly's ServiceAccount can read and write only inside instance namespaces
(through a per-namespace RoleBinding) and its own namespace. Cluster-wide it
can only manage `mf-*` namespaces, and an admission policy enforces even
that. Nothing here reads Secrets outside Mayfly's own namespace.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime

from lightkube import ApiError, AsyncClient, codecs
from lightkube.models.meta_v1 import ObjectMeta
from lightkube.resources.apps_v1 import Deployment
from lightkube.resources.batch_v1 import Job
from lightkube.resources.core_v1 import ConfigMap, Event, Namespace, Pod, Secret

from . import FIELD_MANAGER, LABEL_MANAGED


class Kube:
    def __init__(self, client: AsyncClient | None = None):
        self._client = client

    @property
    def client(self) -> AsyncClient:
        if self._client is None:
            self._client = AsyncClient(field_manager=FIELD_MANAGER)
        return self._client

    # --- namespaces -----------------------------------------------------------

    async def managed_namespaces(self) -> list[Namespace]:
        return [ns async for ns in self.client.list(Namespace, labels={LABEL_MANAGED: "true"})]

    async def namespace(self, name: str) -> Namespace | None:
        try:
            ns = await self.client.get(Namespace, name)
        except ApiError as e:
            if e.status.code == 404:
                return None
            raise
        labels = ns.metadata.labels or {}
        return ns if labels.get(LABEL_MANAGED) == "true" else None

    async def create_namespace(self, name: str, labels: dict, annotations: dict) -> Namespace:
        ns = Namespace(metadata=ObjectMeta(name=name, labels=labels, annotations=annotations))
        return await self.client.create(ns)

    async def annotate_namespace(self, name: str, annotations: dict[str, str | None]) -> None:
        await self.client.patch(
            Namespace,
            name,
            {"metadata": {"annotations": annotations}},
            patch_type=_merge(),
        )

    async def delete_namespace(self, name: str) -> None:
        try:
            await self.client.delete(Namespace, name)
        except ApiError as e:
            if e.status.code != 404:
                raise

    async def watch_namespaces(self) -> AsyncIterator[tuple[str, Namespace]]:
        async for event, ns in self.client.watch(Namespace, labels={LABEL_MANAGED: "true"}):
            yield event, ns

    # --- generic objects ------------------------------------------------------

    async def apply(self, obj: dict) -> None:
        res = codecs.from_dict(obj)
        await self.client.apply(res, field_manager=FIELD_MANAGER, force=True)

    async def create_if_missing(self, obj: dict) -> bool:
        """Create; return False if it already exists. Used for Secrets so
        Mayfly never needs permission to read them."""
        try:
            await self.client.create(codecs.from_dict(obj))
            return True
        except ApiError as e:
            if e.status.code == 409:
                return False
            raise

    # --- instance contents -----------------------------------------------------

    async def deployments(self, ns: str) -> list[Deployment]:
        return [d async for d in self.client.list(Deployment, namespace=ns)]

    async def jobs(self, ns: str) -> list[Job]:
        return [j async for j in self.client.list(Job, namespace=ns)]

    async def job(self, ns: str, name: str) -> Job | None:
        try:
            return await self.client.get(Job, name, namespace=ns)
        except ApiError as e:
            if e.status.code == 404:
                return None
            raise

    async def pods(self, ns: str, labels: dict | None = None) -> list[Pod]:
        return [p async for p in self.client.list(Pod, namespace=ns, labels=labels)]

    async def events(self, ns: str) -> list[Event]:
        evs = [e async for e in self.client.list(Event, namespace=ns)]

        def when(e: Event):
            return e.lastTimestamp or e.eventTime or e.metadata.creationTimestamp or datetime.min.replace(tzinfo=UTC)

        return sorted(evs, key=when)

    async def logs(self, ns: str, pod: str, container: str | None = None, tail: int = 200) -> str:
        lines = []
        async for line in self.client.log(pod, namespace=ns, container=container, tail_lines=tail):
            lines.append(line)
        return "".join(lines)

    async def configmap(self, ns: str, name: str) -> ConfigMap | None:
        try:
            return await self.client.get(ConfigMap, name, namespace=ns)
        except ApiError as e:
            if e.status.code == 404:
                return None
            raise

    async def restart(self, ns: str, deployment: str) -> None:
        stamp = datetime.now(UTC).isoformat()
        await self.client.patch(
            Deployment,
            deployment,
            {"spec": {"template": {"metadata": {"annotations": {"kubectl.kubernetes.io/restartedAt": stamp}}}}},
            namespace=ns,
            patch_type=_merge(),
        )

    # --- Mayfly's own namespace (personal tokens) -----------------------------

    async def own_secrets(self, ns: str, labels: dict) -> list[Secret]:
        return [s async for s in self.client.list(Secret, namespace=ns, labels=labels)]

    async def own_secret(self, ns: str, name: str) -> Secret | None:
        try:
            return await self.client.get(Secret, name, namespace=ns)
        except ApiError as e:
            if e.status.code == 404:
                return None
            raise

    async def create_secret(self, obj: dict) -> None:
        await self.client.create(codecs.from_dict(obj))

    async def delete_secret(self, ns: str, name: str) -> None:
        try:
            await self.client.delete(Secret, name, namespace=ns)
        except ApiError as e:
            if e.status.code != 404:
                raise


def _merge():
    from lightkube.types import PatchType

    return PatchType.MERGE


async def gather_limited(coros, limit: int = 8):
    sem = asyncio.Semaphore(limit)

    async def run(c):
        async with sem:
            return await c

    return await asyncio.gather(*(run(c) for c in coros), return_exceptions=True)
