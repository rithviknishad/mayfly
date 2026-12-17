"""`mayfly-warm`: a CronJob that keeps golden databases ready.

For each `warm` target in the config it creates an instance (owner
mayfly:warm, outside the caps) and destroys it once ready. If the golden for
today's images already exists that takes about a minute; if not, this run
pays the cold build so the next agent doesn't. It also pulls new images onto
the node.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys

from .config import Config
from .context import Context


async def _run() -> list[dict]:
    ctx = Context.build(Config.load())
    try:
        return await ctx.core.warm()
    finally:
        await ctx.core.dns.aclose()


def main() -> None:
    logging.basicConfig(level="INFO", format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    for noisy in ("httpx", "httpx2"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    try:
        results = asyncio.run(_run())
    except Exception:
        logging.exception("warm failed")
        sys.exit(1)
    print(json.dumps({"event": "warmed", "results": results}))
    if any(r.get("error") or r.get("state") != "ready" for r in results):
        sys.exit(1)


if __name__ == "__main__":
    main()
