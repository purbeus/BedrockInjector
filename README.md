# BedrockInjector

Shared native multi-mod CLI injector (`BedrockInjector.exe`) and Win32 GUI launcher (`BedrockLauncher.exe`) for retail **Minecraft Bedrock `1.26.7101.0`** (PE key `6B1C57C1_149EE000`). Zero external runtime dependencies — standard Windows system DLLs only.

## Ecosystem Repositories

- **[BedrockInjector](../BedrockInjector)** — Multi-mod CLI injector, Win32 launcher, manifest manager, AppContainer ACL repair, and startup health monitor.
- **[VibrantPT](../VibrantPT)** — Standalone native DXR 1.1 path-tracing engine (`VibrantPT.dll`, with `DitherTracer` drop-in Style Pack).
- **[BedrockLOD](../BedrockLOD)** — Standalone far-horizon LOD terrain mod (`BedrockLOD.dll` + offline `BedrockLOD-Seeder.exe`) with Distant Simple Shadows and live-safe LevelDB seeding.

## Unified Staging Layout (`BedrockRuntime/`)

```text
BedrockRuntime\              # icacls *S-1-15-2-1:(OI)(CI)(RX)
├── BedrockLauncher.exe
├── BedrockInjector.exe
├── bedrock_mods.json
├── logs\                    # icacls *S-1-15-2-1:(OI)(CI)(M)
├── lod_cache\               # icacls *S-1-15-2-1:(OI)(CI)(M)
├── VibrantPT\               # VibrantPT.dll, .pdb, offsets.json, Streamline DLLs, packs\, sdk\
└── BedrockLOD\              # BedrockLOD.dll, .pdb, BedrockLOD-Seeder.exe, offsets.json
```

## Deterministic Load Order (`bedrock_mods.json`)

Enabled mods are injected in ascending `priority` order via `CreateRemoteThread(LoadLibraryW)`, verifying remote `HMODULE != 0` before injecting the next module:
1. **`VibrantPT`** (`priority: 10`) — Installs passive D3D12 / RenderDragon splice & exposes `VibrantPT_QueryInteropV1`.
2. **`BedrockLOD`** (`priority: 20`) — Detects `VibrantPT.dll` via `GetModuleHandleW` for zero-collision C-ABI interop, or activates standalone Vibrant Visuals `CMD[70]` splice when `VibrantPT` is disabled.

## CLI Usage

```powershell
# Launch Minecraft Bedrock and inject all enabled mods from bedrock_mods.json
.\BedrockInjector.exe --launch --manifest .\bedrock_mods.json

# Inject specific DLLs in explicit order into an already-running or launching instance
.\BedrockInjector.exe --wait --dll .\VibrantPT\VibrantPT.dll --dll .\BedrockLOD\BedrockLOD.dll

# Silent launch via GUI launcher (auto-updates offsets & checks AppContainer ACLs)
.\BedrockLauncher.exe --silent
```

## Building

```powershell
xmake f -p windows -a x64 -m release -y
xmake build
```
