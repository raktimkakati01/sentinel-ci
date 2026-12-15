# Sentinel CI — Product Requirements Document

**Status:** Implemented v0.1.0 (see README for as-built notes) · **Language:** Rust · **Date:** 2026-12-14

## 1. Intent
Jenkins and CircleCI treat security as a plugin: you bolt on scanners, parse their output, and hope someone
reads it. **Sentinel CI is a CI/CD server where security is the engine itself.** Every pipeline run is
scanned, scored, gated and cryptographically attested by default, from a single self-contained binary with
a live dashboard.

## 2. Users
| Persona | Need |
|---|---|
| Developer | Push → see build + security findings in one place, with file/line and fix advice |
| DevOps engineer | Define pipelines as YAML, run them on workers, stream logs |
| Security engineer | Enforce gates (no criticals, no secrets), see risk trend, export SBOM/attestations |

## 3. Goals
- G1 Run YAML-defined pipelines (stages → jobs → steps) with parallel jobs, env, timeouts, retries, `needs` ordering.
- G2 Built-in native scanners (no external tools): **secrets, SAST, dependency CVEs, IaC/Dockerfile, pipeline-config lint, SBOM (CycloneDX 1.5)**.
- G3 **Security gates**: policy thresholds that fail the run; per-run risk score 0–100.
- G4 **Tamper-evident attestations**: every step result is hash-chained and HMAC-signed; run provenance verifiable via API/CLI.
- G5 Live dashboard: runs, live log streaming (SSE), findings explorer, trends, SBOM view, gate verdicts, attestation verifier.
- G6 Triggers: manual (UI/API/CLI), webhook (token-protected), interval schedule.
- G7 Single binary, SQLite persistence, zero external services.
- G8 Secrets management: masked in logs (values never emitted), injected as env.

## 4. Non-goals
- Distributed multi-host agents (workers are in-process tasks; protocol kept simple for later split).
- Container isolation (steps run as host subprocesses in a per-run workspace; documented risk).
- Multi-tenant auth / SSO (single API token).

## 5. Anti-goals (failure even if it "works")
- Scanner false-positive flood → every rule has severity+confidence, allowlists via `# sentinel:ignore`.
- Leaking secrets into logs or DB.
- A security tool that is itself insecure: path traversal, shell injection from API inputs, unauthenticated mutation.

## 6. Functional requirements
### 6.1 Pipeline definition (`sentinel.yml`)
```yaml
name: demo
on: { manual: true, webhook: true, interval_secs: 3600 }
env: { CI: "true" }
policy: { fail_on: high, max_secrets: 0, max_risk: 60 }
stages:
  - name: build
    jobs:
      - name: compile
        steps:
          - run: cargo build
  - name: security
    jobs:
      - name: scans
        steps:
          - scan: secrets
          - scan: sast
          - scan: deps
          - scan: iac
          - scan: sbom
  - name: gate
    jobs:
      - name: policy
        steps: [ { gate: policy } ]
```
Step kinds: `run` (shell), `scan` (builtin), `gate`. Options: `name`, `env`, `timeout_secs`, `retries`, `allow_failure`, `continue_on_findings`.

### 6.2 Scanners
| Scanner | Detects |
|---|---|
| secrets | AWS keys, private keys, GitHub/Slack/Stripe tokens, JWTs, generic high-entropy `password=`/`api_key=`; entropy scoring |
| sast | eval/exec injection, SQLi string-concat, weak crypto (MD5/SHA1), `unsafe`, insecure deserialization, XSS sinks, command injection, hardcoded IPs, TLS verify disabled |
| deps | Cargo.lock, package-lock.json, requirements.txt, go.mod matched against bundled advisory DB with semver ranges |
| iac | Dockerfile (root user, `latest`, ADD, curl\|sh), Kubernetes (privileged, hostNetwork), Terraform (0.0.0.0/0, public S3) |
| pipeline-lint | `curl \| sh`, unpinned downloads, `sudo`, secrets in plain env, disabled TLS |
| sbom | CycloneDX 1.5 JSON with components + purl + sha256 of manifests |

Suppression: `# sentinel:ignore` on or above a line; `.sentinelignore` (path prefixes / `*.ext`) at the scan root.

### 6.3 Gates & scoring
Risk = min(100, 40·crit + 15·high + 5·med + 1·low) over deduped findings. Gate fails when any threshold in `policy` is breached; verdict lists each violated rule.

### 6.4 Attestations
Each completed step produces `{run_id, step, status, output_sha256, findings_sha256, prev_hash, ts}`; `hash = sha256(canonical json)`; `sig = HMAC-SHA256(key, hash)`. Verifier recomputes the chain and signatures; any edit to DB rows breaks verification.

### 6.5 API (REST + SSE)
`GET /api/health` · `GET/POST /api/pipelines` · `POST /api/pipelines/:id/run` · `GET /api/runs` · `GET /api/runs/:id` · `GET /api/runs/:id/logs/stream` (SSE) · `GET /api/runs/:id/findings` · `GET /api/runs/:id/sbom` · `GET /api/runs/:id/attestation` · `GET /api/runs/:id/verify` · `POST /api/runs/:id/cancel` · `GET /api/stats` · `POST /api/hooks/:token`. All routes except `/api/health` and `/api/hooks/:token` require `Authorization: Bearer <token>` (or `?token=` for EventSource). The token is printed at start or set via `SENTINEL_TOKEN`.

### 6.6 Dashboard
Overview (KPIs, pass-rate, risk trend, severity breakdown), Pipelines (list, run, YAML editor), Run detail (stage graph, live terminal, findings, SBOM, attestation chain + verify button), Findings explorer (filter by severity/scanner), Gate verdict banner.

## 7. Non-functional
- Startup < 1s; scanning 10k files < 5s; dashboard works offline (no CDN).
- Log ring buffer cap; step output cap 5 MiB.
- All API input validated; workspace paths canonicalised.

## 8. Quality harness (loop engineering)
`tests/` is the harness: fixture repo `tests/fixtures/vuln-app` with **planted** vulnerabilities and a known-good control file. Loop: `cargo test` → fix → repeat until green. Assertions: every planted vuln detected (recall), control files produce zero findings (precision), gate fails on vuln-app and passes on clean, tampering breaks attestation, secrets never appear in logs, e2e API run over HTTP.

## 9. Milestones
M1 core model + scanners + tests → M2 engine + store + attestation → M3 API → M4 dashboard → M5 e2e harness + polish.

## 10. v0.2 additions (implemented)
- Git source (`git:`), GitHub-style signed webhooks with branch filtering, commit SHA bound into the run attestation.
- Container isolation for steps (`image:`, `network:`), cap-drop/no-new-privileges, container kill on timeout/cancel.
- Users and roles (viewer/developer/admin), PBKDF2 passwords, sessions, login throttling, audit log, role-aware dashboard.
- Outbound notifications (`notify:`).
- **Still out of scope:** remote build agents, SSO/2FA, artifact storage/caching, matrix builds.

## 11. v0.3 additions (implemented)

| ID | Requirement | Verified by |
|----|-------------|-------------|
| F-30 | Matrix jobs: cartesian fan-out, `${{ matrix.k }}` substitution, `MATRIX_<K>` env, max 64 combos | `model::tests`, `ci_features::matrix_*` |
| F-31 | `when:` on steps by trigger kind and branch; skipped steps never fail a run | `when_filters_*`, `when_trigger_matches_the_kind_*` |
| F-32 | Artifacts: glob collection, symlink/escape refusal, SHA-256, size caps, authenticated download with digest re-check | `artifacts::tests`, `ci_api::artifacts_*` |
| F-33 | Dependency cache keyed by `{{ checksum FILE }}`, scoped per pipeline, atomic write | `cache_restores_*` |
| F-34 | Approval steps: run pauses; developer/admin approves or rejects; audited; cancel releases | `approval_*`, `ci_api::approvals_*` |
| F-35 | GitHub commit statuses; PR webhooks build `refs/pull/N/head` as untrusted (no secrets, no cache writes) | `github_commit_status_*`, `ci_api::pull_request_*` |
| F-36 | **Baseline-diff gate** (`policy.new_only`) in both implicit and explicit gates | `policy::baseline_tests`, `baseline_diff_*`, `explicit_gate_*` |
| F-37 | **Provenance bundle** export + offline `sentinel verify-bundle` | `provenance::tests`, `provenance_bundle_*` |
| F-38 | **Failure triage** endpoint and dashboard card | `triage::tests`, `ci_api::triage_*` |

Out of scope for v0.3 (still open): remote agents, SSO/2FA, object-storage artifacts, expression language for `when`.
