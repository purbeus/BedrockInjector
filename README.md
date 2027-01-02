# BedrockInjector (`v2.0.0-dev`)

Shared native multi-mod CLI injector (`BedrockInjector.exe`), Win32 GUI launcher (`BedrockLauncher.exe`), and priority-5 shared host runtime (`BedrockInjector.dll`) for retail **Minecraft Bedrock `1.26.7101.0`** (`6B1C57C1_149EE000`).

- **Toolchain & Runtime:** `clang-cl` C++20 (`/MD`, `/EHa`, release `.pdb`), Windows 10/11 x64 + **VC++ 2015–2022 x64 Redistributable**.
- **Sibling Repos (`C:\Users\kaize\Documents\Projects\`):**
  - `BedrockInjector` — Host runtime (`BedrockInjector.dll`, `priority: 5`), CLI injector, Win32 launcher, auto-updater (`purbeus/BedrockInjector`), dev/release automation (`tools/`).
  - `VibrantPT` — Native DXR 1.1 path-tracing engine (`VibrantPT.dll`, `priority: 10`) + built-in `DitherTracer` Style Pack.
  - `BedrockLOD` — Far-horizon LOD terrain mod (`BedrockLOD.dll`, `priority: 20` + offline `BedrockLOD-Seeder.exe`).

## Shared Host Runtime (`BedrockInjector.dll`) & Steam Deck Proxy (`version.dll`)
- Exports `BedrockHost_QueryApiV1(uint32_t)` ([BedrockHostApiV1.h](src/host/BedrockHostApiV1.h), byte-identical across all 3 repos) and `BedrockInjector_QueryHostApiV3(uint32_t)` (`BedrockHostApiV3`: native terrain/baked-AO stage suppression `HOST_DISABLE_BAKED_VERTEX_AO | HOST_SKIP_NATIVE_TERRAIN` + V3 tile/MERS atlases).
- **World & Generator Access (`HostRuntime.cpp`):** Captures active world folder path, `LevelData`, dimension IDs, and thread-safe `WorldGenerator` terrain queries (including `FlatWorldGenerator::mPrototypeBlocks` and Overworld/Nether/End generators).
- **Canonical Block Visual Registry (`BlockVisualRegistry.{h,cpp}`):** Single cross-repo source of truth for resource-pack block textures, vanilla + user `_mer`/`_mers` PBR maps, biome tints, emissive/cutout classifications, and 16×16 WIC alpha cutout masks (safe copy-out buffer API shared by `VibrantPT` and `BedrockLOD`).
- **WineGDK / Steam Deck In-Process Proxy (`src/proxy/ProxyLoader.cpp` -> `version.dll`):** Exports all 17 Windows System32 `version.dll` ordinals (`@1..@17`) and loads `bedrock_mods.json` in ascending priority order (`5 -> 10 -> 20`) under `WINEDLLOVERRIDES="version=n,b"` without touching `dxgi.dll` or requiring NVIDIA Streamline DLLs.

## Deterministic Load Order & Staging Layout (`BedrockRuntime/`)

```text
BedrockRuntime\              # icacls *S-1-15-2-1:(OI)(CI)(RX)
├── BedrockLauncher.exe      # Win32 GUI + --silent auto-update & ACL check
├── BedrockInjector.exe      # CLI multi-mod injector (priority 5 -> 10 -> 20)
├── BedrockInjector.dll      # Shared Host API (priority 5) + offsets.json
├── bedrock_mods.json        # Enabled mod manifest
├── proxy\version.dll        # Optional WineGDK / Steam Deck proxy loader (17 ordinals)
├── logs\                    # icacls *S-1-15-2-1:(OI)(CI)(M)
├── lod_cache\               # icacls *S-1-15-2-1:(OI)(CI)(M)
├── VibrantPT\               # VibrantPT.dll, offsets.json, Streamline DLLs, packs\, sdk\
└── BedrockLOD\              # BedrockLOD.dll, BedrockLOD-Seeder.exe, offsets.json
```

Load order via `CreateRemoteThread(LoadLibraryW)` (verifying `HMODULE != 0` at each step):
1. `BedrockInjector.dll` (`5`) -> Host API + `BlockVisualRegistry`.
2. `VibrantPT.dll` (`10`) -> RenderDragon D3D12 splice + `VibrantPT_QueryInteropV1`.
3. `BedrockLOD.dll` (`20`) -> Co-loaded interop with `VibrantPT` (zero competing D3D12/ImGui hooks) or standalone Vibrant Visuals hook when `VibrantPT` is disabled.

## CLI & Dev Automation

```powershell
# Build all 3 repos, run ABI + dumpbin checks, stage to BedrockRuntime\, repair ACLs
python tools/direct_dev.py build all

# Commit & push all 3 repos on main
python tools/direct_dev.py git-sync "vX.Y.Z: summary"

# Launch via CLI or silent GUI launcher
.\BedrockInjector.exe --launch --manifest .\bedrock_mods.json
.\BedrockLauncher.exe --silent
```

- Release & packaging pipeline: [docs/RELEASE_PROCESS.md](docs/RELEASE_PROCESS.md)
