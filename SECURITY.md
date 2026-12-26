# Supply-Chain Pinning & Verification Policy

This document records the immutable commit pins, binary SHA-256 checksums, upstream license verifications, and repository hardening controls maintained for `Victoriabri/pudu-ci-workflows`.

---

## 1. Pinned GitHub Actions (40-Char Immutable SHA)

All four reusable workflows pin third-party GitHub Actions to immutable 40-character commit SHAs (never mutable tags like `@v4` or `@main`), verified on **`2026-12-10`**:

| Action | Tag | Pinned SHA-40 (`2026-12-10`) |
| :--- | :---: | :--- |
| `actions/checkout` | `v4` | `11d5960a326750d5838078e36cf38b85af677262` |
| `actions/setup-node` | `v4` | `49933ea5288caeca8642d1e84afbd3f7d6820020` |
| `actions/cache` | `v4` | `0057852bfaa89a56745cba8c7296529d2fc39830` |

### Re-Verifying or Rotating Action Pins

```bash
git ls-remote --tags https://github.com/actions/checkout.git 'refs/tags/v4*' | tail -n 10
git ls-remote --tags https://github.com/actions/setup-node.git 'refs/tags/v4*' | tail -n 10
git ls-remote --tags https://github.com/actions/cache.git 'refs/tags/v4*' | tail -n 10
```

*(Prefer the dereferenced `^{}` commit SHA when a tag is annotated. Future major-version upgrades remain gated on manual `git ls-remote` + upstream `LICENSE` review on the exact target tag. Dependabot for `github-actions` is configured in [`.github/dependabot.yml`](./.github/dependabot.yml) with a 72-hour cooldown.)*

---

## 2. Pinned CLI Binary SHA-256 Checksums & Upstream `LICENSE`

Both `gitleaks` and `trivy` are downloaded over HTTPS (`curl --proto '=https' --tlsv1.2`), verified via `sha256sum -c`, and extracted into an ephemeral `mktemp -d` directory with `tar --no-same-owner` (zero `curl | sh`, and **never** `gitleaks/gitleaks-action`, which requires a commercial license on GitHub Organizations):

| CLI Tarball (CI-Only) | Tag | Pinned SHA-256 (`2026-12-10`) | Upstream `LICENSE` (Verified `2026-12-11`) |
| :--- | :---: | :--- | :---: |
| `gitleaks_8.30.1_linux_x64.tar.gz` | `v8.30.1` | `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb` | **`MIT`** |
| `trivy_0.77.0_Linux-64bit.tar.gz` | `v0.77.0` | `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6` | **`Apache-2.0`** |

### Re-Verifying Upstream Checksums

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

---

## 3. Recommended Branch Protection on `main` (`0 €`)

Because `pudu-ci-workflows` is a public repository, GitHub provides free Branch Protection on `main`:
1. Open **Settings → Branches → Add branch protection rule** for `main`.
2. Enable **Require a pull request before merging** (`>= 1` approval, dismiss stale approvals).
3. Disable **Allow force pushes** and **Allow deletions**.
4. Enable **Require linear history** and **Do not allow bypassing the above settings**.

---

## 4. Public Repository Hygiene

Every PR and commit is verified by `node --test tests/workflows-policy.test.mjs` to ensure zero private secrets, zero private hostnames/FQDNs, zero internal filesystem paths, zero private account/channel IDs, and zero proprietary datasets exist anywhere in this repository.
