---
name: mayfly
description: Spin up a throwaway CARE instance (backend + DB, optionally the SPA) with a fresh database and a public https URL, through the Mayfly MCP server. Use when a task needs a running CARE backend or full stack, e.g. writing or running care_fe Playwright tests, reproducing a bug against real data, or demoing a branch or plug. Also covers resetting the database between test runs and cleaning up.
---

# Mayfly: throwaway CARE instances

Mayfly creates an instance in its own Kubernetes namespace with a fresh
Postgres, demo fixtures, a public URL `https://mf-<id>.rithviknishad.dev`
and an expiry time. The reaper deletes it when the time runs out. Slots are
shared with other agents and people (3 in total, 2 per owner by default), so
reuse and clean up.

Tools come from the `mayfly` MCP server: `list_templates`, `create_instance`,
`wait_until_ready`, `get_instance`, `list_instances`, `extend_instance`,
`reset_database`, `get_logs`, `destroy_instance`.

## The loop

1. **Pick an owner**: `<repo>@<branch>` of your worktree, e.g.
   `care_fe@feat/passkey-login`. Every call that creates uses it, so parallel
   worktrees never share an instance by accident.
2. **Reuse first**: `list_instances(owner=...)`. If one is `ready` or still
   provisioning, use it.
3. **Otherwise create**: `create_instance(name="login-flow", owner=..., profile=..., ttl="2h")`.
   Choose a TTL that covers the task; the server caps it, and the
   error names the maximum. Calling it again with the
   same owner and name returns the same instance, so a retry is safe.
4. **Wait**: `wait_until_ready(id)`. Usually ~20 seconds: the database is
   cloned from a ready-made template. If the backend image is new since the
   last template was built (`database.cloned_from_existing: false`), this
   instance builds it: migrations and fixtures take several minutes. If it
   returns while still provisioning, call it again. If it failed, read
   `problems`, `events` and `logs` in the result before anything else.
5. **Use it**: `app_url` is the origin. `logins` lists the fixture users.
6. **Fresh data per run**: `reset_database(id)` swaps in a fresh copy of the
   seeded database (~15 seconds, including restarting workers). Do this
   before each test run instead of creating another instance.
7. **Need more time?** `extend_instance(id, ttl="1h")`.
8. **Done**: `destroy_instance(id)`. Don't leave it to the reaper if you
   know you're finished: the slot is shared.

## CARE profiles

| Profile | What you get | Use it for |
|---|---|---|
| `playwright` (default) | SPA + API on one origin, fixtures, care_fe's Playwright CI settings (DEBUG on, no login rate limit, 60-min access tokens), CORS open to localhost | Manual checks in a browser, tests whose base URL you can point at `app_url` |
| `playwright-backend` | API only, same settings and fixtures | Running a care_fe checkout's own Playwright suite against a real backend |
| `demo` | SPA + API + fixtures, production-like settings | Showing a branch to people |
| `empty` | SPA + API, migrated DB, no users | First-run flows |

Fixture logins (with `fixtures`): `admin` / `admin` (superuser), and
`care-doctor`, `care-nurse`, `care-staff`, `care-admin`, `care-fac-admin`,
`care-volunteer`, all with password `Ohcn@123`. These are public test
credentials for throwaway data, but still don't paste them into commits.

## care_fe Playwright against a Mayfly backend

care_fe's `playwright.config.ts` serves the SPA itself (`npm run preview` on
`localhost:4000`) and reads `.env.local`. So use `playwright-backend`:

```sh
# after create_instance(profile="playwright-backend", ...) + wait_until_ready
echo "REACT_CARE_API_URL=https://mf-care-login-flow-k3x9.rithviknishad.dev" > .env.local
npm run build            # the preview serves this build, with the API URL baked in
npm run playwright:test  # or a single spec
```

Between runs: `reset_database(id)`, then run again (no rebuild needed).

## Other knobs

- `components={"fixtures": false}` switches a component off; `list_templates`
  shows what exists.
- `env={"backend": {"KEY": "value"}}` overrides backend settings. Values can
  use `{{host}}` and `{{origin}}`. Env values aren't secret: don't put real
  credentials there.
- `images={"backend": "develop"}` picks a published image by git ref, or pass
  a full allowlisted image reference. Arbitrary branches of `care` need an
  image built first; if the error says there's no image for a ref, tell the
  user rather than guessing.

## When things go wrong

- `limit_reached`: read the message. It names your instances; reuse or
  destroy one. Never retry in a loop.
- A failed instance still holds a slot. Read the diagnosis, destroy it, fix
  the cause, then create again.
- `get_logs(id, "care-backend")` (or `care-celery`, `migrate`, `seed`)
  shows the last lines of a component.
- Tell the user the instance's `portal_url`: they can watch it and act on it
  at https://mayfly.rithviknishad.dev.

## Without MCP

Same operations over REST (`/v1`) or the CLI, with `MAYFLY_TOKEN` set:

```sh
mayfly create care --name login-flow --profile playwright-backend --owner care_fe@feat/x --wait
mayfly reset mf-care-login-flow-k3x9
mayfly destroy mf-care-login-flow-k3x9
```
