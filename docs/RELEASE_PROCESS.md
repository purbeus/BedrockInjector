# BedrockInjector Suite Release Process

This document describes the end-to-end release pipeline across all three standalone repositories (`BedrockInjector`, `VibrantPT`, and `BedrockLOD`) and how GitHub Releases are published **without** requiring the GitHub CLI (`gh`).

> **Why no `gh` CLI?**  
> `gh` is not installed on the build machine. Instead, [`tools/publish_release.py`](../tools/publish_release.py) uses Python 3's standard library (`urllib.request`) to call the GitHub REST API directly, authenticating automatically with the token already stored in **Git Credential Manager** via `git credential fill` (or `GITHUB_TOKEN` / `GH_TOKEN` if set in the environment).

---

## Prerequisites
- All three standalone sibling repos checked out under `C:\Users\kaize\Documents\Projects\`:
  - `BedrockInjector` (branch `main`)
  - `VibrantPT` (branch `main`)
  - `BedrockLOD` (branch `main`)
- Shared C-ABI headers kept byte-for-byte identical across repos (enforced automatically by `check_abi.py` during build & packaging):
  - `BedrockHostApiV1.h` (`BedrockInjector/src/host/`, `VibrantPT/mod/src/interop/`, `BedrockLOD/mod/src/interop/`)
  - `BedrockModInteropV1.h` (`VibrantPT/mod/src/interop/`, `BedrockLOD/mod/src/interop/`)
- Git Credential Manager signed in for `https://github.com` (verified automatically when `git push` works).

---

## Step-by-Step Release Checklist

### 1. Bump Version Strings
Update the version number (`X.Y.Z`) in `BedrockInjector`:
- `BedrockInjector/xmake.lua` -> `set_version("X.Y.Z")`
- `BedrockInjector/src/BedrockLauncher.cpp` -> `constexpr const char* kDefaultAppVersion = "X.Y.Z";`

*(The launcher compares `kDefaultAppVersion` / `version.txt` against GitHub's public `/releases/latest` `tag_name` to trigger auto-updates.)*

### 2. Full Build, ABI Guard, Binary Verification & Staging
```powershell
python C:\Users\kaize\Documents\Projects\BedrockInjector\tools\direct_dev.py build all
```
Confirm all gates pass cleanly:
- `[ABI OK]` on `VibrantPT` and `[BedrockLOD ABI OK]` (struct sizes + cross-repo header byte-parity)
- `dumpbin` reports `0 forbidden imports & required exports across 6 binary(s)`
- 6/6 staged binaries in `BedrockRuntime\` match built SHA-256 hashes
- `icacls` reports `0` failed files

### 3. Commit & Push All Three Repos
```powershell
python C:\Users\kaize\Documents\Projects\BedrockInjector\tools\direct_dev.py git-sync "vX.Y.Z: short summary of changes"
```
This commits any modified files across `BedrockInjector`, `VibrantPT`, and `BedrockLOD` and pushes `main` to `origin`.

### 4. Package Portable ZIP, Generate Checksums, Tag & Push Tags
```powershell
python C:\Users\kaize\Documents\Projects\BedrockInjector\tools\package_release.py --tag vX.Y.Z --git-release --no-open
```
This script:
1. Re-verifies ABI guards, 6/6 built-vs-staged SHA-256 parity, all 8 Streamline/NGX DLLs, and portable configs.
2. Produces:
   - `C:\Users\kaize\Documents\Projects\Releases\BedrockInjector-Suite-vX.Y.Z-win64.zip` (includes `version.txt`)
   - `C:\Users\kaize\Documents\Projects\Releases\SHA256SUMS.txt`
3. Tags `vX.Y.Z` on all three repos and pushes `main` + `refs/tags/vX.Y.Z`.

### 5. Publish GitHub Release & Verify Auto-Update Endpoint (No `gh` Required)
```powershell
python C:\Users\kaize\Documents\Projects\BedrockInjector\tools\publish_release.py `
  --tag vX.Y.Z `
  --notes-file C:\path\to\release_notes.md
```
Or pass inline notes with `--notes "..."`.

What `publish_release.py` does:
1. Retrieves the `github.com` token from Git Credential Manager via `git credential fill` (or `GITHUB_TOKEN`/`GH_TOKEN`).
2. Creates (or updates via `PATCH` if the tag release already exists) the GitHub Release on `purbeus/BedrockInjector` with `make_latest: "true"`.
3. Uploads (or replaces) both `BedrockInjector-Suite-vX.Y.Z-win64.zip` and `SHA256SUMS.txt`.
4. Queries the unauthenticated public endpoint `https://api.github.com/repos/purbeus/BedrockInjector/releases/latest` and verifies `tag_name == vX.Y.Z` and both assets are live — guaranteeing existing `BedrockLauncher.exe` users immediately see the update.

---

## Troubleshooting
- **`No GitHub token found`**: Run any authenticated git operation (e.g., `git ls-remote origin`) so Git Credential Manager refreshes credentials, or set `$env:GITHUB_TOKEN`.
- **Network / Sandbox note for AI agents**: `git push`, `package_release.py --git-release`, and `publish_release.py` require network access (outside the default terminal sandbox).
