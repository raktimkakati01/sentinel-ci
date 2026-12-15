# ◆ Sentinel CI

A **DevSecOps-native CI/CD server** in Rust — think Jenkins/CircleCI, but security isn't a plugin, it's the engine.
Every run is scanned by built-in scanners, scored 0–100, gated by policy, and sealed in a signed, hash-chained attestation.
One binary. SQLite. Live dashboard. No external tools required.

```
cargo run --release --bin sentinel -- serve \
  --load examples/vulnerable-app.yml --load examples/clean-app.yml --load examples/self-test.yml
# → dashboard  http://127.0.0.1:9137/#token=<printed token>
```

## What makes it different
| | Jenkins / CircleCI | Sentinel CI |
|---|---|---|
| Security scanning | plugins / orbs + glue | **native**: secrets, SAST, dependency CVEs, IaC, pipeline-lint, CycloneDX SBOM |
| Fail the build on risk | write your own script | `policy:` block + `gate` step, **implicit gate on by default** |
| Proof of what ran | logs you hope nobody edited | **HMAC-signed hash chain** over every step; re-verified from stored logs & findings |
| Secrets in logs | masking plugin | masked at write time; server env never inherited by steps |
| Footprint | JVM + plugins / SaaS | single Rust binary + SQLite |

## Pipeline example
```yaml
name: my-service
on: { manual: true, webhook: true, interval_secs: 3600 }
source: ./path/to/code           # copied into a fresh workspace per run
policy: { fail_on: high, max_secrets: 0, max_risk: 60, block_rules: [IAC010] }
stages:
  - name: build
    jobs:
      - name: compile
        steps:
          - run: cargo build --release
            timeout_secs: 900
            retries: 1
  - name: security
    jobs:                          # jobs in a stage run in parallel
      - name: code
        steps: [ { scan: secrets }, { scan: sast } ]
      - name: supply-chain
        steps: [ { scan: deps }, { scan: sbom } ]
      - name: infra
        steps: [ { scan: iac }, { scan: pipeline } ]
  - name: gate
    jobs: [ { name: policy, steps: [ { gate: policy } ] } ]
```
Step kinds: `run` (shell) · `scan` (`secrets|sast|deps|iac|pipeline|sbom`) · `gate`.
Options: `name`, `env`, `timeout_secs`, `retries`, `allow_failure`, `path` (scan sub-directory).
A failed stage skips the rest. **Risk** = min(100, 40·critical + 15·high + 5·medium + 1·low).

## Git, containers, webhooks, notifications
```yaml
name: my-service
on:
  webhook: true
  webhook_secret: GH_WEBHOOK_SECRET   # name of a stored secret; verifies GitHub's X-Hub-Signature-256
  branches: [main, release/1.2]       # pushes to other branches are ignored (HTTP 202)
git: { url: "https://x-access-token:${GIT_TOKEN}@github.com/org/repo.git", branch: main, depth: 1 }
image: debian:bookworm-slim           # default container for every `run:` step (needs Docker)
notify: { url: "https://hooks.slack.com/services/...", on: failure }   # or `always`
stages:
  - name: test
    jobs:
      - name: unit
        steps:
          - run: make test
            image: rust:1.80          # per-step override
            network: false            # --network none
```
- **Git**: shallow-clones into a fresh workspace; `${SECRET_NAME}` in the URL is filled from the secret store and masked in logs. The resolved commit SHA is stored on the run **and bound into the run's signed attestation**. A webhook push to `refs/heads/<b>` checks out `<b>`. Point a GitHub webhook (content type JSON, `push` events) at `POST /api/hooks/<hook-token>`.
- **Containers**: `docker run --rm --init --cap-drop ALL --security-opt no-new-privileges --pids-limit 1024 --memory 2g`, workspace bind-mounted at `/workspace`, runs as your uid, secrets passed by name (never on the command line), container force-removed on timeout/cancel.
- **Notifications**: JSON POST with a Slack-compatible `text` field (also `pipeline`, `status`, `risk`, `commit`, `verdict`).

## CI/CD features (v0.3)

```yaml
on: { manual: true, webhook: true, pull_requests: true }   # PR builds are UNTRUSTED: no secrets, no cache writes
github: { repo: acme/shop, token_secret: GH_TOKEN }         # commit statuses: pending -> success/failure
policy: { fail_on: high, new_only: true }                   # only findings NEW since the last run can fail the gate
stages:
  - name: test
    jobs:
      - name: unit
        matrix: { runtime: ["18", "20"], os: [debian, alpine] }   # fan-out; ${{ matrix.os }} and $MATRIX_OS available
        steps:
          - run: ./test.sh ${{ matrix.runtime }}
            cache: { key: "deps-{{ checksum package-lock.json }}", paths: [node_modules] }
            artifacts: ["reports/**/*.xml"]                        # downloadable, SHA-256 recorded
  - name: deploy
    jobs:
      - name: prod
        steps:
          - approval: "Deploy to production?"                      # run pauses until a developer/admin decides
          - run: ./deploy.sh
            when: { trigger: [manual, webhook], branch: [main] }   # skipped otherwise
```

Things Jenkins and CircleCI don't give you out of the box:

1. **Baseline-diff gate** (`policy.new_only`) — adopt a security gate on a codebase with existing debt: legacy findings are reported
   (`Δ vs run abc: 0 new · 41 existing · 3 fixed`) but only *new* ones can fail the build. Identity ignores line numbers, so moved code isn't "new".
2. **Offline-verifiable provenance** — `GET /api/runs/:id/bundle` (or the dashboard button) exports a signed bundle with the full
   hash-chained attestation, artifact digests and findings digest. Anyone can audit it without the server:
   `sentinel verify-bundle bundle.json --data .sentinel` (HMAC + chain) or without a key (chain + digests only).
3. **Failure triage** — a failed run explains itself: probable cause, evidence line, and concrete fix ("command not found → use an
   `image:` that has it", "security gate → see Findings"). Deterministic heuristics, no network or LLM.

Pull requests: enable `on.pull_requests`; the webhook builds `refs/pull/N/head` (forks included) as an untrusted run.

## Users & roles
| Role | Can |
|---|---|
| `viewer` | read runs, logs, findings, SBOMs, attestations |
| `developer` | + run pipelines, cancel runs, validate YAML |
| `admin` | + create/edit/delete pipelines, secrets, users, read audit log and webhook tokens |

```
SENTINEL_PASSWORD='<choose-a-long-password>' sentinel user-add alice --role admin    # first user, no token needed
```
Sign in at the dashboard with username/password (12 h session). The startup API token still works as a break-glass admin. Passwords are PBKDF2-HMAC-SHA256 (120k iterations, salted); 5 failed logins lock an account for a minute; password change, disable or delete ends all of that user's sessions; every security-relevant action lands in the audit log (`/api/audit`), and runs record who started them (`manual:alice`).

## CLI
```
sentinel serve [--addr 127.0.0.1:9137] [--data .sentinel] [--workers 4] [--load pipeline.yml ...]
sentinel scan <dir> [--fail-on high] [--json]     # exit 1 if the gate fails — drop into any other CI
sentinel validate pipeline.yml
sentinel user-add <name> --role admin|developer|viewer [--data .sentinel]
```

## API (all routes need `Authorization: Bearer <token|session>` except `/api/health`, `/api/auth/login` and `/api/hooks/:token`)
`POST /api/auth/login` · `GET /api/auth/me` · `POST /api/auth/logout` · `POST /api/auth/password` · `GET/POST /api/users` · `PATCH/DELETE /api/users/:name` · `GET /api/audit`  

`GET/POST /api/pipelines` · `POST /api/pipelines/validate` · `POST /api/pipelines/:id/run` · `GET /api/runs` · `GET /api/runs/:id` ·
`GET /api/runs/:id/logs` · `GET /api/runs/:id/logs/stream` (SSE) · `GET /api/runs/:id/findings?severity=&scanner=` · `GET /api/runs/:id/sbom` ·
`GET /api/runs/:id/attestation` · `GET /api/runs/:id/verify` · `POST /api/runs/:id/cancel` · `GET /api/stats` · `GET/PUT/DELETE /api/secrets[/:name]` · `POST /api/hooks/:token`

Set `SENTINEL_TOKEN` for a stable token, `SENTINEL_KEY` to keep the attestation signing key out of the database, `SENTINEL_ADVISORIES=/path/advisories.json` to replace the bundled advisory snapshot.

## Suppressing findings
`# sentinel:ignore` on or above a line, or a `.sentinelignore` file at the scan root (path prefixes like `tests/fixtures/`, or `*.min.js`).

## Quality harness (loop engineering)
```
make harness     # build → clippy -D warnings → all tests → CLI smoke → dogfood scan; exit 0 only if ALL green
make loop        # repeat until green (fix, save, it re-runs)
```
`tests/fixtures/vuln-app` has **planted** vulnerabilities (recall must find every one); `clean-app` is a control (zero findings allowed).
Engine tests cover parallelism, retries, timeouts (process-group kill), cancellation, secret masking, env isolation,
tamper detection (rewritten logs, injected findings, flipped statuses, deleted chain links) and concurrent runs;
e2e tests drive real HTTP: auth, SSE, webhooks, secrets API, security headers. Sentinel scans its own source clean.

## Layout
`src/model.rs` pipeline + findings · `src/scanners/*` native scanners · `src/policy.rs` gate/risk · `src/engine.rs` orchestrator ·
`src/store.rs` SQLite · `src/attest.rs` chain · `src/api.rs` REST/SSE · `web/` dashboard (vanilla JS, DOM-built, strict CSP) · `docs/PRD.md`

## Honest limitations (v0.3)

- **No remote build agents yet** — everything runs on the machine hosting Sentinel (use `image:` for isolation). This is the biggest gap vs Jenkins/CircleCI.
- Cache and artifacts live on local disk (no S3/object storage, no retention policy; delete `<data>/artifacts` and `<data>/cache` to reclaim space).
- Matrix is capped at 64 combinations per job; `when` supports branch and trigger only (no expressions).
- GitHub status is best-effort (fire and forget) and needs a token secret with `repo:status`; it reports against a commit SHA from the webhook.
- Triage is pattern-based: it explains common failures, and says nothing when it has no evidence.

Earlier limitations still apply:
- **Scanners are pattern/heuristic based**, not full data-flow analysis. Expect false negatives; tune with ignores. The advisory DB is a small bundled snapshot (17 advisories) — point `SENTINEL_ADVISORIES` at your own feed for real use.
- **Single node.** Workers are in-process tasks; there are **no remote build agents** yet, so capacity is one machine.
- **Isolation is opt-in.** Without `image:`, `run:` steps execute as subprocesses of the server user (scrubbed environment, per-run workspace, no sandbox) — don't run untrusted pipelines that way. Containers (`image:`) are a hardening layer, not a VM boundary; `network` defaults to on.
- Pipeline `source:` and `git: file://` can read any host directory the server user can; only admins can define pipelines.
- **No SSO/OIDC/2FA**; local accounts only. No per-pipeline permissions.
- **Attestation key lives in the DB by default**, so someone who can both edit the DB *and* read the key can re-sign history. Use `SENTINEL_KEY` to separate them. Secrets are stored unencrypted in SQLite.
- The webhook endpoint is rate-unlimited (set `webhook_secret` so only signed requests trigger runs); put the server behind TLS/a reverse proxy. Dashboard tokens in `?token=` (SSE only) can appear in proxy logs.
- No artifact storage, build caching or matrix builds; notifications are generic webhooks (Slack-compatible), not native Slack/email.

## License

MIT — see [LICENSE](LICENSE).
