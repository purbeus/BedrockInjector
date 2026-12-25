# BedrockInjector

Shared native multi-mod CLI injector (`BedrockInjector.exe`), Win32 GUI launcher (`BedrockLauncher.exe`), and shared host runtime DLL (`BedrockInjector.dll`) for retail **Minecraft Bedrock `1.26.7101.0`** (PE key `6B1C57C1_149EE000`).

**Runtime Prerequisite:** Windows 10/11 x64 + **Microsoft Visual C++ 2015–2022 x64 Redistributable** (all native binaries are built with `/MD` and `/EHa`).

## Ecosystem Repositories

- **[BedrockInjector](../BedrockInjector)** — Shared Host API runtime (`BedrockInjector.dll`), multi-mod CLI injector, Win32 launcher, manifest manager, AppContainer ACL repair, and startup health monitor.
- **[VibrantPT](../VibrantPT)** — Standalone native DXR 1.1 path-tracing engine (`VibrantPT.dll`, with `DitherTracer` drop-in Style Pack).
- **[BedrockLOD](../BedrockLOD)** — Standalone far-horizon LOD terrain mod (`BedrockLOD.dll` + offline `BedrockLOD-Seeder.exe`) with Distant Simple Shadows, live client RAM chunk capture, and live-safe LevelDB seeding.

## Unified Staging Layout (`BedrockRuntime/`)

```text
BedrockRuntime\              # icacls *S-1-15-2-1:(OI)(CI)(RX)
├── BedrockLauncher.exe
├── BedrockInjector.exe
├── BedrockInjector.dll      # Shared Host API (priority 5) + BedrockInjectorDll.pdb
├── offsets.json             # Host offsets for 1.26.7101.0 (6B1C57C1_149EE000)
├── bedrock_mods.json
├── logs\                    # icacls *S-1-15-2-1:(OI)(CI)(M)
├── lod_cache\               # icacls *S-1-15-2-1:(OI)(CI)(M)
├── VibrantPT\               # VibrantPT.dll, .pdb, offsets.json, Streamline DLLs, packs\, sdk\
└── BedrockLOD\              # BedrockLOD.dll, .pdb, BedrockLOD-Seeder.exe, offsets.json
```

## Deterministic Load Order (`bedrock_mods.json`)

Enabled mods are injected in ascending `priority` order (**`5 -> 10 -> 20`**) via `CreateRemoteThread(LoadLibraryW)`, verifying remote `HMODULE != 0` before injecting the next module:
1. **`BedrockInjector`** (`priority: 5`) — Loads `BedrockInjector.dll` first, exposes `BedrockHost_QueryApiV1` (`BedrockHostApiV1.h`), world metadata, and lock-free `WorldGenerator` terrain sampling.
2. **`VibrantPT`** (`priority: 10`) — Installs passive D3D12 / RenderDragon splice, streams live `LevelChunk` snapshots, & exposes `VibrantPT_QueryInteropV1` (`BedrockModInteropV1.h`).
3. **`BedrockLOD`** (`priority: 20`) — Detects `BedrockInjector.dll` + `VibrantPT.dll` via `GetModuleHandleW` for zero-collision C-ABI interop, or activates standalone Vibrant Visuals `CMD[70]` splice when `VibrantPT` is disabled.

## CLI Usage

```powershell
# Launch Minecraft Bedrock and inject all enabled mods from bedrock_mods.json (default 60s timeout)
.\BedrockInjector.exe --launch --manifest .\bedrock_mods.json

# Inject specific DLLs in explicit order into an already-running or launching instance (default 120s timeout)
.\BedrockInjector.exe --wait --dll .\BedrockInjector.dll --dll .\VibrantPT\VibrantPT.dll --dll .\BedrockLOD\BedrockLOD.dll

# Silent launch via GUI launcher (auto-updates offsets & checks AppContainer ACLs)
.\BedrockLauncher.exe --silent
```

## Building & Audit

```powershell
xmake f -p windows -a x64 -m release -y
xmake build
```

- Ecosystem security, GPU lifetime & reliability audit: [docs/AUDIT_ECOSYSTEM_v1.0.md](docs/AUDIT_ECOSYSTEM_v1.0.md)

