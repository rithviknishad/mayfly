"""Resolve one image variant's git refs to commit SHAs (variants.yml).

Reads a matrix entry from $V: {"variant", "repo", "ref", "plugs", ...} as
written in variants.yaml. Prints GitHub step outputs:

  sha       the care or care_fe commit to build
  version   APP_VERSION-style label: <sha7>+<plug>.<sha7>...
  plugs     care: the ADDITIONAL_PLUGS JSON; care_fe: [{name, repo, sha}]
  sources   the resolved variant as stable JSON; stamped on the image as a
            label, and compared with the published one to skip no-op builds
"""

import json
import os
import re
import subprocess
import sys


def resolve(repo: str, ref: str) -> str:
    if re.fullmatch(r"[0-9a-f]{40}", ref):
        return ref
    out = subprocess.run(
        ["git", "ls-remote", f"https://github.com/{repo}", ref], capture_output=True, text=True, check=True
    ).stdout
    refs = {name: sha for sha, name in (line.split("\t") for line in out.splitlines())}
    for name in (f"refs/heads/{ref}", f"refs/tags/{ref}^{{}}", f"refs/tags/{ref}"):
        if name in refs:
            return refs[name]
    sys.exit(f"{repo}: no branch or tag {ref!r}")


def main() -> None:
    part = sys.argv[1]  # care | care_fe
    v = json.loads(os.environ["V"])
    sha = resolve(v["repo"], v["ref"])
    plugs = [{**p, "sha": resolve(p["repo"], p["ref"])} for p in v.get("plugs", [])]
    version = "+".join([sha[:7]] + [f"{p['name']}.{p['sha'][:7]}" for p in plugs])
    if part == "care":
        out = [{"name": p["name"], "package_name": f"git+https://github.com/{p['repo']}.git", "version": f"@{p['sha']}"} for p in plugs]
    else:
        out = [{"name": p["name"], "repo": p["repo"], "sha": p["sha"]} for p in plugs]
    sources = {**v, "sha": sha, "plugs": plugs}
    print(f"sha={sha}")
    print(f"version={version}")
    print(f"plugs={json.dumps(out)}")
    print(f"sources={json.dumps(sources, sort_keys=True)}")


if __name__ == "__main__":
    main()
