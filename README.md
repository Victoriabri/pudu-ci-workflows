# pudu-ci-workflows (Reusable GitHub Actions · `MIT` · `0 €/mes`)

Generic, hardened **Reusable Workflows** (`on: workflow_call`) for Node.js repositories, designed to run on GitHub Free (`0 €/mes`) with strict supply-chain pinning, least-privilege permissions, and Fail-Fast CI lanes.

> **Architecture note:** `ci-node-fast.yml` and `ci-node-full.yml` are a modular split of the planned `ci-node.yml` workflow so callers can run the Fast Lane (`< 90 s` / docs-only `< 30 s`, zero Chromium) on every push and gate the Full Lane (builds, cached Playwright E2E, Trivy FS) on non-draft PRs and `main`.

---

## 1. Included Reusable Workflows

| Workflow | Trigger | Target SLO | Scope |
| :--- | :---: | :---: | :--- |
| `.github/workflows/ci-node-fast.yml` | `workflow_call` only | `< 90 s` (`< 30 s` docs-only) | `gitleaks` CLI `v8.30.1` (SHA-256, `mktemp`/`--no-same-owner`, `--verbose --redact`), optional Mermaid lint (supports spaces & `&` via comma/newline-separated targets), hardened lockfile SPDX gate (`prod`/`dev` split + scoped `SPDX_ID:package_name` exceptions + copyleft hard veto + `strict-provenance: true` default with always-on validation of present `resolved`/`integrity` + optional deterministic CycloneDX 1.5 JSON `sbom-out`), optional fail-closed `python-requirements` (`==` + `--hash=sha256:`), optional `install-deps: false` + `node-test-files` (zero `npm ci` for self-contained Node tests), or `npm ci --ignore-scripts` + fast unit script, plus deterministic `$GITHUB_STEP_SUMMARY` Markdown table (`if: always()`). |
| `.github/workflows/ci-node-full.yml` | `workflow_call` only | Full PR / `main` | `npm ci --ignore-scripts` (default `true`), validated build scripts, optional cached Playwright E2E, and `Trivy fs` `v0.77.0` vulnerability/secret scan (CLI binary verified by SHA-256 in isolated `mktemp` dir, blocking `--ignore-unfixed` gate + informational unfixed `HIGH`/`CRITICAL` visibility table in `$GITHUB_STEP_SUMMARY`). |
| `.github/workflows/ci-governance-generic.yml` | `workflow_call` only | `< 45 s` (`timeout 10m`) | 100% repo-agnostic Docs-as-Code & Governance CI: `gitleaks` CLI `v8.30.1` (SHA-256), optional `node --test` directory, eval harness runner, docs/registry drift check, Mermaid lint (spaces & `&` supported), Markdown Dual Budget (exact line count via `awk` & bytes, warn `>= 80%`, fail `> 100%`), and deterministic `$GITHUB_STEP_SUMMARY` Markdown table (`if: always()`). |
| `.github/workflows/security-weekly.yml` | `workflow_call` only | `<= 10 m` (`< 1%` Free quota) | Scheduled weekly security hygiene (`Gitleaks v8.30.1` full history + `Trivy fs v0.77.0` blocking `--ignore-unfixed` + unfixed `HIGH`/`CRITICAL` summary + optional SPDX lockfile re-audit with `strict-provenance: true` default and CycloneDX 1.5 `sbom-out`, optional `python-requirements` gate, optional production `npm audit`, plus `$GITHUB_STEP_SUMMARY`). |

---

## 2. Mandatory Pre-Publication Verification (`Gate H3` · Human-Only)

> **Publication Gate (`H3`):** Creating the public GitHub repository and pushing this directory is strictly a **human-only action**. Before publishing, verify every placeholder and security control below.

### A. Pinned GitHub Actions (40-Char Immutable SHA) & Re-Verification
Never leave `REPLACE_WITH_VERIFIED_SHA40` or mutable tags (`@v4`, `@main`) in production workflows. All four reusable workflows are pinned to the immutable commit SHAs verified on **`2026-12-10`**:

| Action | Tag | Pinned SHA-40 (`2026-12-10`) |
| :--- | :---: | :--- |
| `actions/checkout` | `v4` | `11d5960a326750d5838078e36cf38b85af677262` |
| `actions/setup-node` | `v4` | `49933ea5288caeca8642d1e84afbd3f7d6820020` |
| `actions/cache` | `v4` | `0057852bfaa89a56745cba8c7296529d2fc39830` |

To re-verify or rotate pins live on your workstation before publication or upgrades:

```bash
git ls-remote --tags https://github.com/actions/checkout.git 'refs/tags/v4*' | tail -n 10
git ls-remote --tags https://github.com/actions/setup-node.git 'refs/tags/v4*' | tail -n 10
git ls-remote --tags https://github.com/actions/cache.git 'refs/tags/v4*' | tail -n 10
```

*(Prefer the dereferenced `^{}` commit SHA when a tag is annotated. Future upgrades to Node 24 Action majors remain explicitly **`unverified / H3-gated`** until human verification via `git ls-remote` + upstream `LICENSE` review on the exact tag.)*

### B. Pinned CLI Binary SHA-256 Checksums & Upstream `LICENSE` Check
Both `gitleaks` and `trivy` are downloaded over HTTPS (`curl --proto '=https' --tlsv1.2`), verified via `sha256sum -c`, and extracted into an ephemeral `mktemp -d` directory with `tar --no-same-owner` (zero `curl | sh`, and **never** `gitleaks/gitleaks-action`, which requires a paid commercial license on GitHub Organizations):

| CLI Tarball (CI-Only) | Tag | Pinned SHA-256 (`2026-12-10`) | Upstream `LICENSE` (Verified `2026-12-11`) |
| :--- | :---: | :--- | :---: |
| `gitleaks_8.30.1_linux_x64.tar.gz` | `v8.30.1` | `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb` | **`MIT`** *(verified `2026-12-11`)* |
| `trivy_0.77.0_Linux-64bit.tar.gz` | `v0.77.0` | `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6` | **`Apache-2.0`** *(verified `2026-12-11`)* |

```bash
# Gitleaks v8.30.1 (linux_x64)
curl --proto '=https' --tlsv1.2 -fsSL \
  "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_checksums.txt" \
  | grep "gitleaks_8.30.1_linux_x64.tar.gz"

# Trivy v0.77.0 (Linux-64bit)
TRIVY_VER="0.77.0"
curl --proto '=https' --tlsv1.2 -fsSL \
  "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VER}/trivy_${TRIVY_VER}_checksums.txt" \
  | grep "trivy_${TRIVY_VER}_Linux-64bit.tar.gz"
```

Upstream `LICENSE` files at the exact pinned release tags were verified on `2026-12-11` (`gitleaks v8.30.1` = `MIT`; `trivy v0.77.0` = `Apache-2.0`).

### C. Enable Free Branch Protection on `main` (`0 €`)
Because `pudu-ci-workflows` is a **public** repository, GitHub provides free Branch Protection on `main`:
1. Open **Settings → Branches → Add branch protection rule** for `main`.
2. Enable **Require a pull request before merging** (`>= 1` approval, dismiss stale approvals).
3. Disable **Allow force pushes** and **Allow deletions**.
4. Enable **Require linear history** (recommended) and **Do not allow bypassing the above settings**.

### D. Public Hygiene Check (Mandatory Before First Push)
Confirm zero private secrets, zero private hostnames/FQDNs, zero internal filesystem paths, zero private account/channel IDs, and zero proprietary, non-commercial, or sanctioned datasets exist anywhere in this directory (generic CI logic and synthetic fixtures only).

---

## 3. Caller Usage Example (Pin by Immutable SHA-40 Only)

Callers MUST pin reusable workflows by an immutable **40-character commit SHA** (never `@main`):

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
    uses: <owner>/pudu-ci-workflows/.github/workflows/ci-node-fast.yml@<40-CHAR-COMMIT-SHA>
    with:
      node-version: "22"
      ignore-scripts: true
      unit-test-script: "test:unit"
      strict-provenance: true
      sbom-out: "reports/sbom.cdx.json"

  full:
    needs: [fast]
    if: github.event_name == 'push' || github.event.pull_request.draft == false
    uses: <owner>/pudu-ci-workflows/.github/workflows/ci-node-full.yml@<40-CHAR-COMMIT-SHA>
    with:
      node-version: "22"
      ignore-scripts: true
      build-scripts: "build"
```

*(Note: `ready_for_review` belongs strictly on the caller's `on.pull_request.types` — never inside reusable `on: workflow_call` — so Draft PRs trigger the `full` job automatically once marked ready.)*

### Governance & Weekly Security Caller Examples

```yaml
# Governance / Docs-as-Code repository
jobs:
  governance:
    uses: <owner>/pudu-ci-workflows/.github/workflows/ci-governance-generic.yml@<40-CHAR-COMMIT-SHA>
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
    uses: <owner>/pudu-ci-workflows/.github/workflows/security-weekly.yml@<40-CHAR-COMMIT-SHA>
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

---

## 4. Third-Party CI Tooling & Licensing Notice (CI-Only / No Redistribution)

- This repository is licensed under **`MIT`** (see [LICENSE](./LICENSE)).
- External CI utilities downloaded at runtime (`gitleaks` CLI `v8.30.1`, `Trivy` CLI `v0.77.0`, GitHub Actions, and optional Playwright Chromium browsers) are used **strictly inside ephemeral CI runners for verification/testing** and are **never packaged, embedded, or redistributed** in release artifacts or commercial deliverables.
- **Compliance Verification (`2026-12-11`):** Binary SHA-256 checksums (`2026-12-10`, re-verified `2026-12-11`) and upstream `LICENSE` files at exact release tags (`gitleaks v8.30.1` = `MIT`; `trivy v0.77.0` = `Apache-2.0`) were human-verified before public publication.
- `gitleaks/gitleaks-action` is intentionally excluded to preserve `0 €/mes` operation without commercial Action license obligations.
