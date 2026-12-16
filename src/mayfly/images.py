"""Image references: normalising, the allowlist, and tag -> digest.

Instances pin every caller-chosen image to a digest at create time, so a
running instance never changes underneath a test when a tag moves.
"""

from __future__ import annotations

import re

import httpx

from .errors import InvalidSpec, Unavailable
from .hosts import slugify
from .models import ImageRequest
from .templates import ImageSlot

_ACCEPT = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)


def normalize(ref: str) -> str:
    """postgres:17 -> docker.io/library/postgres:17, traefik/whoami -> docker.io/traefik/whoami"""
    ref = ref.strip()
    first, _, rest = ref.partition("/")
    if not rest:
        return f"docker.io/library/{ref}"
    if "." not in first and ":" not in first and first != "localhost":
        return f"docker.io/{ref}"
    return ref


def split(ref: str) -> tuple[str, str, str | None, str | None]:
    """-> (registry, repository, tag, digest) for a normalised reference."""
    ref = normalize(ref)
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    registry, _, repo = ref.partition("/")
    tag = None
    if ":" in repo.rsplit("/", 1)[-1]:
        repo, tag = repo.rsplit(":", 1)
    return registry, repo, tag, digest


def allowed(ref: str, allowlist: list[str]) -> bool:
    """Entries ending in "/" allow every repository under them; others name
    one repository exactly. Tags and digests don't matter."""
    registry, repo, _, _ = split(ref)
    path = f"{registry}/{repo}"
    for entry in allowlist:
        if entry.endswith("/") and path.startswith(entry):
            return True
        if path == entry:
            return True
    return False


def check_allowed(ref: str, allowlist: list[str]) -> None:
    if not allowed(ref, allowlist):
        raise InvalidSpec(
            f"Image {ref} isn't on the allowlist.",
            hint="Allowed prefixes: " + ", ".join(allowlist),
        )


def looks_like_image(text: str) -> bool:
    """An image reference names a registry ("ghcr.io/...") or carries a tag
    or digest. Anything else is a git ref, so branches like "feat/x" work."""
    first = text.split("/", 1)[0]
    return "@" in text or ":" in text or ("/" in text and "." in first)


def choose(slot_name: str, slot: ImageSlot, req: ImageRequest | str | None) -> str:
    """The image reference (tag form) a request maps to."""
    if req is None:
        return slot.default
    if isinstance(req, str):
        req = ImageRequest(image=req) if looks_like_image(req) else ImageRequest(ref=req)
    if req.image:
        return req.image
    ref = (req.ref or "").strip()
    if not ref:
        return slot.default
    if ref in slot.refs:
        return slot.refs[ref]
    if slot.pattern:
        return slot.pattern.format(ref=slugify(ref))
    known = ", ".join(sorted(slot.refs)) or "none"
    raise InvalidSpec(
        f"No published {slot_name} image for ref {ref!r}.",
        hint=f"Refs with images: {known}. You can also pass a full image reference from the allowlist.",
    )


class Resolver:
    """Resolves tags to digests against any OCI registry with anonymous pull."""

    def __init__(self, client: httpx.AsyncClient | None = None):
        self.client = client or httpx.AsyncClient(timeout=20, follow_redirects=True)
        self._tokens: dict[tuple[str, str], str] = {}

    async def digest(self, ref: str) -> str:
        registry, repo, tag, digest = split(ref)
        if digest:
            return digest
        host = "registry-1.docker.io" if registry == "docker.io" else registry
        url = f"https://{host}/v2/{repo}/manifests/{tag or 'latest'}"
        headers = {"Accept": _ACCEPT}
        tok = self._tokens.get((host, repo))
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        try:
            r = await self.client.head(url, headers=headers)
            if r.status_code == 401:
                tok = await self._token(r.headers.get("www-authenticate", ""), repo)
                self._tokens[(host, repo)] = tok
                headers["Authorization"] = f"Bearer {tok}"
                r = await self.client.head(url, headers=headers)
        except httpx.HTTPError as e:
            raise Unavailable(f"Couldn't reach the registry for {ref}: {e}.")
        if r.status_code == 404:
            raise InvalidSpec(f"Image {ref} doesn't exist.", hint="Check the tag, or build and publish it first.")
        if r.status_code >= 400:
            raise Unavailable(f"Registry answered {r.status_code} for {ref}.")
        d = r.headers.get("docker-content-digest")
        if not d:
            raise Unavailable(f"Registry gave no digest for {ref}.")
        return d

    async def _token(self, challenge: str, repo: str) -> str:
        params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        realm = params.pop("realm", None)
        if not realm:
            raise Unavailable("Registry asked for auth without a token realm.")
        params.setdefault("scope", f"repository:{repo}:pull")
        r = await self.client.get(realm, params=params)
        r.raise_for_status()
        body = r.json()
        return body.get("token") or body.get("access_token")

    async def pin(self, ref: str) -> tuple[str, str]:
        """-> (name without tag, digest) for kustomize's `images:` entry."""
        registry, repo, _tag, _ = split(ref)
        return f"{registry}/{repo}", await self.digest(ref)
