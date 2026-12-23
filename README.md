# Mayfly

Throwaway app instances on Kubernetes, created by agents over MCP and by
people through a web portal. Each instance gets its own namespace, a fresh
database, a public https URL and an expiry time. A reaper deletes it, its
DNS record included, when the time runs out.

CARE ([ohcnetwork/care](https://github.com/ohcnetwork/care) +
[care_fe](https://github.com/ohcnetwork/care_fe)) is the first template. The
engine knows nothing about CARE: a template is a kustomize base plus optional
components, profiles and a small `template.yaml`.

It runs on the `avocado` k3s cluster. The platform wiring (namespace, RBAC,
admission fence, secrets, tunnel) lives in
[systems.nix](https://github.com/rithviknishad/systems.nix) under
`k8s/mayfly/`, documented in `docs/mayfly.md` there.

| | |
|---|---|
| Portal | https://mayfly.rithviknishad.dev (GitHub sign-in, allowlist) |
| MCP | https://mayfly.rithviknishad.dev/mcp (bearer token) |
| REST | https://mayfly.rithviknishad.dev/v1 (bearer token) |
| Instances | `https://mf-<template>-<name>-<rand>.rithviknishad.dev` |

## Use it

**Agents (Claude Code).** Create a token on the portal's Tokens page, then
either install the plugin (MCP server + skill):

```sh
export MAYFLY_TOKEN=mft_...
claude plugin marketplace add rithviknishad/mayfly
claude plugin install mayfly@mayfly
```

or add just the server:

```sh
claude mcp add --transport http mayfly https://mayfly.rithviknishad.dev/mcp \
  --header "Authorization: Bearer $MAYFLY_TOKEN"
```

The skill (`plugin/skills/mayfly/SKILL.md`) tells agents the loop: reuse by
owner, create, wait, `reset_database` between test runs, destroy when done.

**People.** Sign in at https://mayfly.rithviknishad.dev with a GitHub login
on the allowlist. Everyone on the list shares one Mayfly and sees every
instance.

**Scripts and CI.**

```sh
uv tool install git+https://github.com/rithviknishad/mayfly
mayfly create care --name login-flow --profile playwright-backend --ttl 1h --wait
mayfly reset mf-care-login-flow-k3x9
mayfly destroy mf-care-login-flow-k3x9
```

## How it works

```
agents ─┐                    ┌─ ns mf-care-login-flow-k3x9  (expires 18:00Z)
people ─┼─ mayfly server ────┤    redis, api, celery, fe, Ingress
CLI/CI ─┘  /mcp /v1 /        └─ ns mf-care-demo-p2qd ...
            │
            ├─ shared Postgres: golden_care_<key> templates + mf_<id> per instance,
            │                   and `mayfly` (the audit log, kept forever)
            ├─ Cloudflare DNS: one proxied CNAME per host -> the tunnel
            ├─ reaper CronJob (every 5 min): DNS record, database, namespace
            └─ warm CronJob (every 6 h): keeps a golden ready for new images
```

- **State lives on the namespace** (labels, annotations, and a `mayfly-spec`
  ConfigMap with the request and rendered overlay), so the server can
  restart at any time. The one record that outlives instances is the audit
  log, below.
- **History (audit log).** Every change is recorded in the `events` table
  of the `mayfly` database on the shared Postgres: create, extend, reset and
  other actions, destroy (by a person, an agent or the reaper, with why),
  and minting or revoking tokens. Each row says who (`github:<login>`,
  `token:<name>` plus who minted that token, or `mayfly:reaper`), through
  which door (portal, mcp, api, cli, reaper, warm), what was asked (the full
  create request), and whether it worked; refused requests are rows too.
  Destroy also stores the instance's last state and timeline. Nothing
  prunes it and a trigger refuses UPDATE, DELETE and TRUNCATE. The portal's
  History page filters it by person, change, door and instance, and a gone
  instance's page shows its record. If Postgres is unreachable the request
  still goes through and the event is logged as an `audit-unsaved` JSON
  line instead.
- **Provisioning is a pipeline** of Jobs and waits declared by the template
  (CARE: migrate, fixtures, snapshot, app up), advanced by a level-triggered
  loop in the server.
- **Layers**, lowest first: template base, components, profile env, caller
  env, caller patches. Template variables (`{{host}}`, `{{origin}}`, `{{id}}`)
  are filled after `kustomize build`.
- **Policy pass** on every rendered object: only workload kinds, image
  allowlist, no host access, `automountServiceAccountToken: false`, low
  priority class. Mayfly adds a ResourceQuota, LimitRange and a default-deny
  NetworkPolicy around every instance.
- **Golden databases**: one shared Postgres holds a database + role per
  instance and "golden" template databases, keyed by what decides their
  contents (backend image digest, components, build Jobs, fixture-time
  env). A warm instance is a `CREATE DATABASE … TEMPLATE` away from ready
  (16 s end to end for CARE, against ~8 minutes cold); the first instance
  for a new key builds the golden, and the `mayfly-warm` CronJob keeps one
  ready for the latest images. `reset_database` re-clones from the golden.

### Safety

- The ServiceAccount can only manage `mf-*` namespaces carrying the managed
  label, enforced by a ValidatingAdmissionPolicy in systems.nix, and can't
  read Secrets outside its own namespace.
- The Cloudflare token can edit the whole zone, so the DNS code only creates
  or deletes `mf-*` names that carry a `mayfly:<namespace>` comment, and
  re-reads a record before deleting it.
- Personal tokens are stored as SHA-256 hashes, one Secret each, revoked by
  deleting it. The audit log keeps a token's id, name and minter, never the
  token.
- Instance roles can't connect to the `mayfly` database (CONNECT is revoked
  from PUBLIC, as for every database Mayfly makes).

## Templates

```
templates/<name>/
  template.yaml        hosts, image slots, components, env groups, secrets,
                       pipeline, actions, logins, urls
  base/                kustomize base; Jobs labelled
                       mayfly.rithviknishad.dev/step or .../action run later
  components/<c>/      kustomize Components a caller can switch on
  profiles/<p>.yaml    components + params + env + image presets
```

`templates/hello` is the minimal example (one whoami container). Add a
directory, push, and the new image serves it.

### Image variants: CARE with plugs

care only installs plugs at build time, and care_fe registers overridable
components at build time too, so a profile that needs a plug names an
**image variant**. `images/variants.yaml` lists them; the `image variants`
workflow builds each one daily and on every change to that file, as
`ghcr.io/rithviknishad/mayfly-care:variant-<name>` (care + backend plugs,
`ADDITIONAL_PLUGS` carried into the runtime image) and
`ghcr.io/rithviknishad/mayfly-care-fe:variant-<name>` (care_fe + its MFE
plugs at `/plugs/<name>/`, served by the SPA's own nginx). Refs are
resolved to SHAs, stamped on the image, and an unchanged variant isn't
rebuilt, so its golden database stays warm.

The profile then sets `images:` (used when the caller names none) and,
for MFEs, `MAYFLY_PLUG_CONFIGS` in its backend env: the `migrate` step
writes those `plug_config` rows, so they land in the golden. Their URLs
must be relative, since a golden serves instances on other hosts.
`templates/care/profiles/passkeys.yaml` is the example.

## Develop

```sh
uv sync
uv run pytest            # needs kustomize on PATH; Postgres tests need MAYFLY_TEST_PG (see tests/test_pg.py)
MAYFLY_ENV=dev MAYFLY_DEV_LOGIN=$USER MAYFLY_PUBLIC_URL=http://localhost:8000 \
  KUBECONFIG=~/.kube/some-test-cluster uv run mayfly-server
```

Integration testing used a kind cluster with `k8s/mayfly` from systems.nix
applied, `dns.provider: none` and the image loaded with `kind load`.

CI runs the tests and pushes `ghcr.io/rithviknishad/mayfly:latest` on every
push to main. `.github/workflows/care-fe-image.yml` builds the care_fe images
the CARE template uses (daily for `develop`, or on demand for any ref).
