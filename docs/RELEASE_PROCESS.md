# BedrockInjector Suite Release Process

End-to-end build, verification, packaging, and GitHub Release workflow across `BedrockInjector`, `VibrantPT`, and `BedrockLOD` (branch `main`, no `gh` CLI required — [`tools/publish_release.py`](../tools/publish_release.py) uses Python `urllib.request` + Git Credential Manager).

## 1. Bump Version (`X.Y.Z`)
- `BedrockInjector/xmake.lua` -> `set_version("X.Y.Z")`
- `BedrockInjector/src/BedrockLauncher.cpp` -> `constexpr const char* kDefaultAppVersion = "X.Y.Z";`

## 2. Build, Verify ABI/Imports & Stage All 3 Repos
```powershell
python C:\Users\kaize\Documents\Projects\BedrockInjector\tools\direct_dev.py build all
```
Required gates:
- `[ABI OK]` on `VibrantPT` and `[BedrockLOD ABI OK]` (struct sizes + byte-identical `BedrockHostApiV1.h` / `BedrockModInteropV1.h`).
- `dumpbin` reports `0` forbidden imports & required exports across all 6 binaries.
- 6/6 staged binaries in `BedrockRuntime\` match built SHA-256 hashes; `icacls` reports `0` failed files.

## 3. Sync Git Across All 3 Repos
```powershell
python C:\Users\kaize\Documents\Projects\BedrockInjector\tools\direct_dev.py git-sync "vX.Y.Z: concise summary"
```

## 4. Package Portable ZIP, Checksums & Git Tags
```powershell
python C:\Users\kaize\Documents\Projects\BedrockInjector\tools\package_release.py --tag vX.Y.Z --git-release --no-open
```
Outputs `Releases\BedrockInjector-Suite-vX.Y.Z-win64.zip` + `SHA256SUMS.txt` and pushes `main` + `vX.Y.Z` tag on all 3 repos.

## 5. Publish GitHub Release & Verify Auto-Update Endpoint
```powershell
python C:\Users\kaize\Documents\Projects\BedrockInjector\tools\publish_release.py --tag vX.Y.Z --notes-file <notes.md>
```
Creates/updates the `purbeus/BedrockInjector` release (`make_latest: "true"`), uploads the ZIP + `SHA256SUMS.txt`, and verifies `https://api.github.com/repos/purbeus/BedrockInjector/releases/latest` reports `tag_name == vX.Y.Z`.
