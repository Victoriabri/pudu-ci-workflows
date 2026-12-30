<!-- SPDX-License-Identifier: MIT -->
## Summary

- **Goal:** `<concise description of what changed and why>`
- **Scope:** `<workflow or test files modified>`
- **Rollback Plan:** `git revert <squash-sha>` *(this repository uses squash-merges on `main`)*

---

## Verification Matrix (`pass` / `fail` / `not verified`)

| Check | Status | Evidence / Notes |
| :--- | :---: | :--- |
| **Workflow Policy Tests (`node --test tests/workflows-policy.test.mjs`)** | `not verified` | `<pass/fail counts and exit code>` |
| **SHA-40 Action & SHA-256 CLI Pinning** | `not verified` | `<verified against SECURITY.md>` |
| **SPDX & Public Hygiene** (MIT only, 0 secrets, 0 PII, 0 internal paths) | `not verified` | `<verified / notes>` |

---

## Pre-Merge Checklist

- [ ] Opened from a clean feature/agent branch (no direct push to `main`).
- [ ] All GitHub Actions pinned by immutable 40-char SHA, `permissions: contents: read`, `persist-credentials: false`, and explicit `timeout-minutes`.
- [ ] Zero plaintext secrets, private hostnames/paths, or unverified claims introduced.
- [ ] Downstream caller pins (`Victoriabri/pudu-ci-workflows@<SHA-40>`) noted if a bump is required.
