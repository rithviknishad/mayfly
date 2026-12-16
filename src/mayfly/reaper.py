"""The reaper: a CronJob, separate from the server on purpose.

Instances still expire if the server is down or wedged. Each run deletes
expired instances (DNS record first, then the namespace) and sweeps DNS
records whose namespace is gone. MAYFLY_REAP_ALL=1 reaps every instance
(`just mayfly-reap-all`).
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys

from .config import Config
from .context import Context


async def _run(everything: bool) -> dict:
    ctx = Context.build(Config.load())
    try:
        return await ctx.core.reap(everything=everything)
    finally:
        await ctx.core.dns.aclose()


def main() -> None:
    logging.basicConfig(level="INFO", format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    for noisy in ("httpx", "httpx2"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    everything = os.environ.get("MAYFLY_REAP_ALL") == "1"
    try:
        result = asyncio.run(_run(everything))
    except Exception:
        logging.exception("reaper failed")
        sys.exit(1)
    print(json.dumps({"event": "reaped", **result}))


if __name__ == "__main__":
    main()
