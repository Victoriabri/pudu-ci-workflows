# pudu-ci-workflows

![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![GitHub Actions](https://img.shields.io/badge/GitHub%20Actions-Reusable%20Workflows-2088FF?logo=githubactions&logoColor=white)
![Dependabot Cooldown](https://img.shields.io/badge/Dependabot-72h%20Cooldown-025E8C?logo=dependabot&logoColor=white)
![Cost](https://img.shields.io/badge/GitHub%20Free-0%20%E2%82%AC%2Fmo-2ea44f)

Hardened, zero-cost **Reusable GitHub Actions Workflows** (`on: workflow_call`) for Node.js and Docs-as-Code repositories—built with immutable SHA-40 action pinning, SHA-256-verified security binaries, SPDX license/provenance gates, CycloneDX 1.5 SBOM output, and least-privilege permissions.

## Why This Exists

Small teams and independent maintainers often face a false trade-off between **fast feedback** and **supply-chain rigor** on GitHub Free. `pudu-ci-workflows` splits CI into four modular, repo-agnostic lanes so every push gets sub-90-second security and license checks without burning free minutes on heavyweight builds, while PRs, `main`, and weekly schedules enforce deeper scans.

```mermaid
flowchart LR
  Push["Push / Draft PR"] --> Fast["ci-node-fast.yml (< 90s)"]
  PR["Ready PR / main"] --> Fast
  Fast --> Full["ci-node-full.yml (Build + E2E + Trivy)"]
  Docs["Docs / Governance PR"] --> Gov["ci-governance-generic.yml (< 45s)"]
  Cron["Weekly Schedule"] --> Weekly["security-weekly.yml (<= 10m)"]
```

---

## 1. Included Reusable Workflows

| Workflow | Trigger | Target SLO | Primary Scope |
| :--- | :---: | :---: | :--- |
| [`.github/workflows/ci-node-fast.yml`](./.github/workflows/ci-node-fast.yml) | `workflow_call` | `< 90 s` (`< 30 s` docs) | `Gitleaks` secret scan, hardened lockfile SPDX/provenance gate + optional CycloneDX 1.5 SBOM, optional fail-closed `python-requirements` gate, fast unit or zero-install `node --test`, Mermaid lint, and `$GITHUB_STEP_SUMMARY`. |
| [`.github/workflows/ci-node-full.yml`](./.github/workflows/ci-node-full.yml) | `workflow_call` | Ready PR / `main` | `npm ci --ignore-scripts`, validated build scripts, optional cached Playwright E2E, and `Trivy fs` vulnerability/secret scan. |
| [`.github/workflows/ci-governance-generic.yml`](./.github/workflows/ci-governance-generic.yml) | `workflow_call` | `< 45 s` (`timeout 10m`) | Repo-agnostic Docs-as-Code CI: `Gitleaks`, optional `node --test` dir, eval harness, registry drift check, Mermaid lint, Markdown Dual Budget (`lines` & `bytes`), and `$GITHUB_STEP_SUMMARY`. |
| [`.github/workflows/security-weekly.yml`](./.github/workflows/security-weekly.yml) | `workflow_call` | `<= 10 m` (`< 1%` quota) | Full-history `Gitleaks`, `Trivy fs`, optional lockfile SPDX + `strict-provenance` + CycloneDX 1.5 SBOM re-audit, optional `python-requirements` gate, optional production `npm audit`, and `$GITHUB_STEP_SUMMARY`. |

<details>
<summary>Detailed security & execution capabilities per workflow</summary>

- **`ci-node-fast.yml`:** `gitleaks` CLI `v8.30.1` (SHA-256 verified, `mktemp`/`--no-same-owner`, `--verbose --redact`); optional Mermaid lint (supports spaces & `&` via comma/newline-separated targets); hardened lockfile SPDX gate (`prod`/`dev` split, scoped `SPDX_ID:package_name` exceptions, copyleft hard veto, `strict-provenance: true` default with always-on validation of present `resolved`/`integrity`, optional deterministic CycloneDX 1.5 JSON `sbom-out`); optional fail-closed `python-requirements` (`==` + `--hash=sha256:`); optional `install-deps: false` + `node-test-files` (zero `npm ci` for self-contained Node tests) or `npm ci --ignore-scripts` + fast unit script; deterministic `$GITHUB_STEP_SUMMARY` Markdown table (`if: always()`).
- **`ci-node-full.yml`:** `npm ci --ignore-scripts` (default `true`), validated build scripts, optional cached Playwright E2E, `Trivy fs` `v0.77.0` vulnerability/secret scan (CLI binary verified by SHA-256 in isolated `mktemp` dir, blocking `--ignore-unfixed` gate + informational unfixed `HIGH`/`CRITICAL` visibility table in `$GITHUB_STEP_SUMMARY`), and optional deterministic build provenance manifest (`provenance-out` + `provenance-subjects`, own schema `pudu-ci-workflows/build-provenance/v1`, `0600` atomic).
- **`ci-governance-generic.yml`:** `gitleaks` CLI `v8.30.1` (SHA-256), optional `node --test` directory, eval harness runner, docs/registry drift check, Mermaid lint (spaces & `&` supported), Markdown Dual Budget (exact line count via `awk` & bytes, warn `>= 80%`, fail `> 100%`), and deterministic `$GITHUB_STEP_SUMMARY` Markdown table (`if: always()`).
- **`security-weekly.yml`:** Scheduled weekly security hygiene (`Gitleaks v8.30.1` full history + `Trivy fs v0.77.0` blocking `--ignore-unfixed` + unfixed `HIGH`/`CRITICAL` summary + optional sanitized SARIF 2.1.0 outputs `gitleaks-sarif-out`/`trivy-sarif-out` + optional SPDX lockfile re-audit with `strict-provenance: true` default and CycloneDX 1.5 `sbom-out`, optional `python-requirements` gate, optional production `npm audit`, plus `$GITHUB_STEP_SUMMARY`).

</details>

---

## 2. Caller Usage Examples (Immutable SHA-40 Pinning Only)

Callers MUST pin reusable workflows by an immutable **40-character commit SHA** (never `@main`):

### Node.js Fast + Full Lanes

```yaml
name: CI
on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
  push:
    branches: [main]

permissions:
  contents: read

concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}

jobs:
  fast:
    uses: Victoriabri/pudu-ci-workflows/.github/workflows/ci-node-fast.yml@<40-CHAR-COMMIT-SHA>
    with:
      node-version: "22"
      ignore-scripts: true
      unit-test-script: "test:unit"
      strict-provenance: true
      sbom-out: "reports/sbom.cdx.json"

  full:
    needs: [fast]
    if: github.event_name == 'push' || github.event.pull_request.draft == false
    uses: Victoriabri/pudu-ci-workflows/.github/workflows/ci-node-full.yml@<40-CHAR-COMMIT-SHA>
    with:
      node-version: "22"
      ignore-scripts: true
      build-scripts: "build"
```

*(Note: `ready_for_review` belongs strictly on the caller's `on.pull_request.types` — never inside reusable `on: workflow_call` — so Draft PRs trigger the `full` job automatically once marked ready.)*

### Governance / Docs-as-Code & Weekly Security Lanes

```yaml
# Governance / Docs-as-Code repository
jobs:
  governance:
    uses: Victoriabri/pudu-ci-workflows/.github/workflows/ci-governance-generic.yml@<40-CHAR-COMMIT-SHA>
    with:
      node-version: "22"
      node-test-dir: "tools"
      mermaid-lint-script: "tools/lint-mermaid.mjs"
      mermaid-lint-targets: |
        docs/Architecture & Design
        docs/PLAYBOOK.md
      budget-dir: "core-docs"
      budget-max-lines: 150
      budget-max-bytes: 10000
```

```yaml
# Weekly Security Hygiene (Monday 04:00 UTC · <= 10m · < 1% GitHub Free quota)
on:
  schedule:
    - cron: "0 4 * * 1"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  weekly-security:
    uses: Victoriabri/pudu-ci-workflows/.github/workflows/security-weekly.yml@<40-CHAR-COMMIT-SHA>
    with:
      run-gitleaks: true
      run-trivy: true
      lockfiles: "package-lock.json"
      strict-provenance: true
      sbom-out: "reports/weekly-sbom.cdx.json"
```

### Supply-Chain Provenance, Python Requirements & CycloneDX 1.5 SBOM Inputs

Both `ci-node-fast.yml` and `security-weekly.yml` support these supply-chain inputs without adding extra GitHub Actions or npm dependencies:

| Input | Type | Default | Behavior |
| :--- | :---: | :---: | :--- |
| `strict-provenance` | `boolean` | `true` | Fail-closed by default: requires HTTPS `registry.npmjs.org` `.tgz` `resolved` URL (no credentials, query, fragment, or traversal) plus strict canonical Base64 round-trip SRI `integrity` (`sha256` / `sha384` / `sha512`) on every external lockfile entry. Any present `resolved` or `integrity` field is **always** validated even if a caller passes `strict-provenance: false`. Declared local workspaces verified on disk (`package.json`, no symlinks), verified workspace links, and `inBundle` packages with a verified parent remain allowed. |
| `sbom-out` | `string` | `""` | Optional workspace-relative path to write a deterministic **CycloneDX 1.5 JSON** SBOM when the SPDX audit passes (`0` violations). Enforces workspace confinement (rejects `..`, absolute paths, control/BiDi characters, and symlinks anywhere in the path chain), writes atomically with `0600` permissions, and appends a compact summary row (`specVersion: 1.5`, component count, and file SHA-256) to `$GITHUB_STEP_SUMMARY`. |
| `python-requirements` | `string` | `""` | Optional comma- or newline-separated workspace-relative `requirements.txt` paths (symlink-confined). Enforces exact `==` pins with at least one `--hash=sha256:<64hex>` per package, blocks dangerous flags (`--extra-index-url`, `--index-url`, `--find-links`, `--trusted-host`, `-e`/`--editable`, `-r`/`-c`) and unpinned URLs/VCS/local paths, and publishes counts in `$GITHUB_STEP_SUMMARY` (`if: always()`). |
| `gitleaks-sarif-out` / `trivy-sarif-out` *(weekly)* | `string` | `""` | Optional workspace-relative paths in `security-weekly.yml` to write strict-allowlist sanitized **SARIF 2.1.0** reports (`0600` atomic, symlink-confined, redacts `message` and strips `snippet`, `contextRegion`, `properties`, `artifacts`, and volatile fingerprint metadata, logging result count + SHA-256 in `$GITHUB_STEP_SUMMARY` while preserving blocking exit codes). |
| `provenance-out` / `provenance-subjects` *(full)* | `string` | `""` | Optional workspace-relative output path and comma/newline-separated build artifact paths in `ci-node-full.yml` to emit a deterministic **build provenance JSON manifest** (`schema: "pudu-ci-workflows/build-provenance/v1"`, SHA-256 digests sorted lexicographically, `0600` atomic, symlink-confined, summary SHA-256 in `$GITHUB_STEP_SUMMARY`). Lightweight self-contained format—does not claim external framework conformance. |

---

## 3. Local Policy Verification (Zero External Dependencies)

This repository ships with a self-contained Node.js policy and offline execution test suite ([`tests/workflows-policy.test.mjs`](./tests/workflows-policy.test.mjs)) requiring **zero npm dependencies**:

```bash
node --test tests/workflows-policy.test.mjs
```

The suite deterministically verifies:
- **Workflow hardening:** SPDX `MIT` headers, `workflow_call` triggers, `permissions: contents: read` (zero write scopes or `pull_request_target`/`workflow_run`), bounded `timeout-minutes`, `persist-credentials: false`, immutable SHA-40 action pins, HTTPS+TLS 1.2 `curl`, and zero `${{ }}` interpolation inside `run:` blocks.
- **Supply-chain checksums & quotas:** Verified `Gitleaks` and `Trivy` SHA-256 checksums and `security-weekly.yml` timeout `<= 10m`.
- **Offline execution & parity:** Real `spdx_gate` execution (`strict-provenance` PASS/FAIL, deterministic CycloneDX 1.5 SBOM with `0600` permissions, workspace symlink confinement), `dual_budget` → `$GITHUB_STEP_SUMMARY` wiring, YAML `safe_load` parsing, and public-repo hygiene checks.

---

## 4. Supply-Chain Pinning, Security & Licensing

- **Pinning & Verification Policy:** Full tables of pinned GitHub Action SHA-40 commits (`actions/checkout`, `actions/setup-node`, `actions/cache`), CLI binary SHA-256 checksums (`gitleaks v8.30.1`, `trivy v0.77.0`), live re-verification commands, and recommended branch protection settings are documented in [**`SECURITY.md`**](./SECURITY.md).
- **License:** This repository is licensed under **`MIT`** (see [`LICENSE`](./LICENSE)).
- **Third-Party CI Tooling (CI-Only / No Redistribution):** External CI utilities downloaded at runtime (`gitleaks` CLI `v8.30.1` `MIT`, `Trivy` CLI `v0.77.0` `Apache-2.0`, GitHub Actions, and optional Playwright Chromium browsers) run **strictly inside ephemeral CI runners for verification/testing** and are never packaged or redistributed in release artifacts. `gitleaks/gitleaks-action` is intentionally excluded to preserve `0 €/mo` operation without commercial Action license obligations.
