# Bedrock Mod Ecosystem — v1.0.0 Security, GPU Lifetime & Reliability Audit

- **Audit Target:** `BedrockInjector` (`main`), `VibrantPT` (`refactor/vibrantpt-interop`), `BedrockLOD` (`main`)
- **Retail Bedrock Target:** `1.26.7101.0` (`6B1C57C1_149EE000`)
- **Toolchains & Profiles:** Windows x64 `clang-cl` C++20 (`/MD`, `/EHa`, release `.pdb`s), `dxc -WX -O3`, `LowVram4GB` (`<= 96 MB` BedrockLOD / `<= 340 MB` VibrantPT) & `Desktop8GB+`
- **ABI Locks Verified:**
  - `VibrantPT/tools/check_abi.py`: `FrameConstants=368B`, `TexelCacheParams=1088B`, `FinalPostCBData=448B`, `EmissiveLight=32B`, `InstanceMetadata=32B`, 33 flags (`TEXEL_CACHE_FLAG_*`).
  - `BedrockLOD/tools/check_abi.py`: `LodQuad=12B`, `LodFrameCBData=256B`, `BedrockLodLiveColV1=16B`, byte-identical 3-repo `BedrockHostApiV1.h` & 2-repo `BedrockModInteropV1.h`.

---

## 1. Baseline Hardening Checklist (`S-01..S-12`, `G-01..G-08`, `P-01..P-02`)

### 1.1 GPU Lifetime & Stability (`G-01..G-08`)

| ID | Status | Scope & Resolution |
| :--- | :--- | :--- |
| **G-01** | `FIXED` | `VibrantPT/mod/src/hook/ResourceStateTracker.cpp`: On resize resource creation failure (`EnsureAuxiliaryResources`), calls `DeferReleaseResources()` instead of clearing `mDeferredReleases`, preventing 4 GB `DXGI_ERROR_DEVICE_REMOVED`. |
| **G-02** | `FIXED` | `VibrantPT/mod/src/hook/D3D12Hook.cpp` (`Uninstall`), `BedrockLOD/mod/src/render/HorizonRenderer.cpp` (`Shutdown(false)`), and `BedrockLOD/mod/src/d3d12/StandaloneD3D12Hook.cpp` (`Uninstall`): Drain command queue / splice fence idle prior to GPU teardown. |
| **G-03** | `FIXED` | Aligned upload, descriptor, BLAS, and splice rings to `>= 4` slots across `TexelCache.h`, `GBufferDownsamplePass.h`, `ChunkGeometryPool.h`, `AccelerationStructureManager.h`, `ActorGeometryCapture.h`, `RayQueryLightingPass.h`, `BedrockLOD/LodGpuArena.h`, and `StandaloneD3D12Hook.cpp`; wired direct-queue GPU fence retirement from `D3D12Hook.cpp` into `ResourceStateTracker`. |
| **G-04** | `FIXED` | `VibrantPT/mod/src/dxr/RayQueryLightingPass.h/.cpp`: Moved all 8 function-local `static` variables to class members, reset all state in `Shutdown()`, invoke `Shutdown()` on partial `Initialize()` failure, and added `static_assert(sizeof(abi::FrameConstants) <= kCbSlotBytes)`. |
| **G-05** | `FIXED` | `VibrantPT/mod/src/dxr/ChunkGeometryPool.cpp`, `AccelerationStructureManager.cpp`, `RayQueryLightingPass.cpp`, `emitter_sort.hlsl`: Added `SelectNearestActiveEmitters` (`std::nth_element` over all 65,536 emitter slots within 256 m cube) + 4-slot `mNearEmitterSlotsUpload` bound to `t1` for `CSMortonCodes` so nearest 16,384 emitters are always selected instead of silently truncating slots `>= 16,384`. |
| **G-06** | `FIXED` | Added `std::isfinite` guards on CPU camera, view matrix, and world ingestion before `floor`/`int32` casts in `VibrantPT` (`D3D12Runtime.cpp`, `HaltonJitter.cpp`, `StandaloneChunkStreamer.cpp`, `RayQueryLightingPass.cpp`) and `BedrockLOD` (`LodManager.cpp`, `HorizonRenderer.cpp`). |
| **G-07** | `FIXED` | `VibrantPT/mod/src/dxr/CutoutAlphaAtlas.h/.cpp`: Made `mGpuUploaded` `std::atomic<bool>`, abort upload cleanly if `Map()` fails, and reset upload state whenever new alpha masks are appended. |
| **G-08** | `FIXED` | `VibrantPT/mod/shaders/ray_helpers.hlsli`: Added 64-step candidate cap across all 4 non-opaque `Proceed()` loops to prevent 4 GB dense-foliage GPU TDRs (extended in Part C to `glass_composite.hlsl`). |

### 1.2 Security, Loader & Persistence (`S-01..S-12`)

| ID | Status | Scope & Resolution |
| :--- | :--- | :--- |
| **S-01** | `FIXED` | `BedrockInjector/src/BedrockLauncher.cpp`: Verified `L"\\icacls.exe"`, propagated `RunFixPermissionsElevated` failure visibly via UI / `MessageBoxW`, and confirmed zero dead legacy launchers remain in `VibrantPT/tools/`. |
| **S-02** | `FIXED` | `BedrockInjector/src/host/HostRuntime.cpp`, `VibrantPT/mod/src/standalone/BedrockOffsets.cpp`, `BedrockLOD/mod/src/bedrock/BedrockOffsets.cpp`: Validated all loaded/cached RVAs against host PE `.text` bounds, escaped JSON writes, and switched cache persistence to atomic temp file + `MoveFileExW`. |
| **S-03** | `FIXED` | `VibrantPT/mod/src/standalone/BedrockOffsets.cpp`, `StandaloneWorldAdapter.cpp`: Never silently promote `mOffsetsVerified = true` on unseen PEs (`IsProvisionalUnseenPe()`); require live finite camera coordinates, plausible FOV `[0.2..2.8]`, and dimension `0..2` before arming. |
| **S-04** | `FIXED` | `BedrockInjector/src/BedrockLauncher.cpp`: Exact `CommandLineToArgvW` token matching for `--fix-acls` / `--silent`, verify target directory contains `BedrockLauncher.exe` and `BedrockInjector.{dll,exe}`, and pass `/L` to `icacls` to avoid symlink traversal. |
| **S-05** | `FIXED` | `BedrockInjector/src/host/HostRuntime.cpp`, `VibrantPT/mod/src/standalone/StandaloneEntry.cpp`, `BedrockLOD/mod/src/entry/DllMain.cpp`: Removed all `GetModuleHandleExA` / `GetModuleFileNameA` (Windows Loader Lock) calls from every VEH handler; match `RIP` lock-free against startup-cached module address ranges. |
| **S-06** | `FIXED` | Pinned all 3 injected DLLs (`BedrockInjector.dll`, `VibrantPT.dll`, `BedrockLOD.dll`) at initialization with `GET_MODULE_HANDLE_EX_FLAG_PIN` to prevent `DLL_PROCESS_DETACH` loader-lock UAF. |
| **S-07** | `FIXED` | End-to-end wide Win32 (`GetLogDirW`, `CreateFileW`, `GetModuleFileNameW`, `std::filesystem::path`) across `LogDir.h`, `AsyncLogger.cpp`, `StandaloneEntry.cpp`, `BedrockOffsets.cpp` (removed CWD fallback in `TempPathOf`), `RenderDragonFrontend.cpp`, `RenderDragonDumper.cpp`, and `BedrockLOD` `Logger.cpp`/`LodDatabase.cpp`. |
| **S-08** | `FIXED` | Rejected `!std::isfinite` float settings before clamping and switched JSON writes to atomic temp file + `MoveFileExW` across `VibrantPT/SettingsStore.cpp`, `BedrockLOD/Settings.cpp`, `BedrockInjector/Manifest.h`, and string-aware `UpsertJsonKey` in `BedrockLauncher.cpp`. |
| **S-09** | `FIXED` | `BedrockLauncher.cpp`: Numeric dot-separated semver sort (`1.26 > 1.9`) + non-blocking worker thread (`WM_APP+1`). `BedrockInjector.cpp`: Bounded `--timeout` (60 s default `--launch`, 120 s `--wait`). |
| **S-10** | `FIXED` | `VibrantPT/mod/src/style/StylePackManager.cpp`: Open `canonFile` (post-canonicalization), reject duplicate (case-insensitive) / overlong (`> 48`) / illegal-character IDs, and reject non-finite floats. |
| **S-11** | `FIXED` | `VibrantPT/mod/src/dlss/StreamlineManager.cpp`: Load Streamline/DLSS DLLs using `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`. |
| **S-12** | `FIXED` | `ChunkGeometryPool.cpp` explicit `uint32_t` overflow guards; `VibrantPT/tools/check_abi.py` replaced `eval()` with safe `ast.parse` evaluator; `RenderDragonDumper.cpp` gated AppContainer trigger-file polling behind explicit `VIBRANTPT_ENABLE_RD_DUMP_POLL=1` opt-in. |

### 1.3 CPU & GPU Performance (`P-01..P-02`)

| ID | Status | Scope & Resolution |
| :--- | :--- | :--- |
| **P-01** | `FIXED` | `AsyncLogger`: `std::deque` ring + persistent `_wfopen` handles + `std::call_once` `GetLogDirW`. `RayQueryLightingPass`: Cache settings-derived `TexelCacheParams` by `SettingsStore::Revision()`. `FrameTelemetry`: Copy `presentMs` outside `mHistoryMutex` and skip sort when F8/benchmark inactive. `ActorGeometryCapture`: Reuse `mFrameDraws` vector. |
| **P-02** | `FIXED` | `VibrantPT/mod/shaders/emitter_sort.hlsl` & `RayQueryLightingPass.cpp`: Dynamically size `CSBitonicSort`/`CSBitonicSortLocal` to `nextPow2(selectedCount)` (`256..16384`) instead of always sorting 16,384 keys. |

---

## 2. Part C — Newly Discovered & Fixed P0/P1 Bugs

### 2.1 `BedrockInjector` Release & Dev Tooling

- **[P0] PowerShell command injection under UAC (`tools/package_release.py`):** Generated `Setup-And-Launch.bat` interpolated `%~f0` / `%ROOT%` directly inside PowerShell double-quoted strings. Fixed by passing paths via `$env:SELF_BAT` / `$env:ROOT` environment variables.
- **[P0] Batch variable expansion bug (`tools/package_release.py`):** `%INSTALL_VC%` inside parenthesized `if (...)` expanded before `set /p`, causing declining `winget` VC++ install to misfire. Fixed with `EnableDelayedExpansion` and `!INSTALL_VC!`.
- **[P1] Packaging & dev-loop hardening (`tools/package_release.py`, `tools/direct_dev.py`, `tools/collect_audit.py`):**
  - Added `/L` + `errorlevel` checks on `icacls`, `MSVCP140.dll` pre-check, `"schemaVersion": 1` manifest parity, strict `--tag` regex, pre-package ABI verification, single-pass SHA-256 hashing including `logs/.keep` / `lod_cache/.keep`, atomic ZIP/SHA write, and branch validation in `--git-release`.
  - Fixed path traversal (`is_relative_to`) in `direct_dev.py` `resolve_repo_file` / `cmd_apply_patch`, CRLF-preserving atomic patching, `VibrantPT/sdk` staging parity, `windowscodecs.dll` in `ALLOWED_SYS_DLLS`, `git status --porcelain -uall` rename parsing, locked-file `safe_copy` fallback, and portable `Path(__file__)` roots.
  - Fixed NUL-byte `_csv.Error` crash & negative index guard in `collect_audit.py` `dump_hitch_digest`, plus `OSError` resilience across live logs/WALs.

### 2.2 `VibrantPT` Core Runtime, DXR & Shaders

- **[P0] Open D3D12 command list leak & ping-pong desync (`mod/src/hook/D3D12Hook.cpp`, `mod/src/hook/RenderDragonSplice.cpp`):** Early `return false` or `resetOk` short-circuit left opened command lists in `RdSpliceSlot` unclosed, causing permanent 1-in-6-frame `E_FAIL` on wraparound, and advanced `mStateTracker->AdvanceRenderDragonPingPong()` before `listCPre`/`listC`/`listB` closed. Fixed by tracking per-list open flags and closing all opened lists on any abort, and advancing ping-pong only after `listB->Close()` succeeds.
- **[P0] Cross-thread `TriggerWorldReset` race & GPU UAF (`mod/src/hook/D3D12Hook.cpp`, `mod/src/hook/RenderDragonSplice.cpp`):** Background `StandaloneChunkStreamer` waited on `mRdSpliceFenceEvent` and called `mPreActorDepth.Reset()` concurrently with the render thread, and `EnsureRdSpliceResources` skipped `FlushCommandQueueIdle` when `prevMismatch == false`. Fixed by deferring fence drain + `mPreActorDepth.Reset()` to `ProcessPendingWorldResetOnRenderThread()` and always calling `FlushCommandQueueIdle` in `EnsureRdSpliceResources` whenever any existing splice texture is non-null.
- **[P0] Dangling pointer UAF & off-thread teardown in `HookCreateCommittedResource` (`mod/src/hook/D3D12Hook.cpp`):** `mHdrRgba16fTargets.front()->GetDesc()` dereferenced potentially freed raw pointers, and legacy reload bursts mutated `mStateTracker`/`mStreamline` off the render thread. Fixed by skipping legacy UAV/reload tracking in `RenderDragonPrimary` mode, caching `mHdrRgba16fWidth`/`mHdrRgba16fHeight` instead of dereferencing stored pointers, and deferring legacy reload teardown via `mPendingLegacyReload`.
- **[P0] Unchecked TLAS buffer/scratch resize failure (`mod/src/dxr/AccelerationStructureManager.cpp`):** On 4 GB VRAM allocation failure, `BuildRaytracingAccelerationStructure` still wrote into undersized `mTlasBuffer`/`mTlasScratch`. Fixed by requiring `prebuild.ResultDataMaxSizeInBytes <= mTlasBufferSize && prebuild.ScratchDataSizeInBytes <= mTlasScratchSize`.
- **[P0] Unfenced BLAS compaction readback race (`mod/src/dxr/AccelerationStructureManager.h/.cpp`):** 4-slot compaction ring read back after only 3 frames without checking slot occupancy. Fixed by expanding `kCompactionRingSlots` to 8, gating compaction readback on `buildDirectFrame + 6`, and skipping new compaction queries if `compactSlot` still has pending entries.
- **[P0] Unsynchronized Dear ImGui context across UI & render threads (`mod/src/overlay/ImGuiOverlay.h/.cpp`):** `HookWndProc` called `ImGui_ImplWin32_WndProcHandler` concurrently with `RenderOnPresent` / `Shutdown`, and `mOrigWndProc` was non-atomic. Fixed with `mImGuiMutex` and `std::atomic<WNDPROC>`.
- **[P0] Divergent `QuadReadLaneAt` after early return (`mod/shaders/translucent_composite.hlsl`):** Active water lanes called `QuadReadLaneAt` after sibling sky lanes returned early, risking NaN water reflections. Fixed by computing `quadAllTopWater` before the `interiorSky` early-return block.
- **[P1] Unbounded 4 GB VRAM leak & data race in `AccelerationStructureManager.cpp`:** `thread_local sBlasDestroyQueue` only popped 1 item when `mQueuedBuildsScratch.empty()` and never cleared on `Shutdown()`, while `mDirectFrameCounter` raced across threads. Fixed by making `mDirectFrameCounter` `std::atomic<uint64_t>` and moving `mBlasDestroyQueue` to a class member drained unconditionally every frame (8–32 resources/frame) and cleared in `Shutdown()`.
- **[P1] Unchecked `CreateEventW`, ignored fence timeouts, handle leak & render-thread `ShowCursor` (`ImGuiOverlay.cpp`):** Checked `mFenceEvent` creation, cleaned up partial init on failure, made `WaitForFenceValue` return `bool` (skipping render on timeout, 2000 ms wait on resize/shutdown), and replaced render-thread `SetLodVisible(false)` with atomic store.
- **[P1] Unchecked `SetEventOnCompletion` / `Signal` HRESULTs (`D3D12Hook.cpp`):** Guarded both calls so failed event registration skips the 2000 ms stall and failed `Signal` never records an unsignaled fence value.
- **[P1] Cross-pixel UAV read-write race (`translucent_composite.hlsl`) & unbounded `Proceed()` loops (`glass_composite.hlsl`):** Replaced cross-pixel `g_OutColor0[refrPx]` reads with same-pixel sanitized `behindCol`; capped all 3 `RayQuery::Proceed()` loops in `glass_composite.hlsl` (64 / 64 / 16 steps) and sanitized `behindCol` against `+Inf`.
- **[P2 Fixed Opportunistically]:** Moved function-local `static` style PSOs in `RenderDragonSplice.cpp` to `D3D12Runtime` members cleared in `ReleaseRdSpliceResources()`, and synced `g_SwapChainAllowTearingApplied` on `ResizeBuffers`/`ResizeBuffers1` fallback in `D3D12Hook.cpp`.

### 2.3 `BedrockLOD` Engine, Storage & Shaders

- **[P0] Self-deadlock on non-recursive `mMutex` (`mod/src/render/HorizonRenderer.h/.cpp`):** `RecordLodPasses` held `mMutex` and called `Initialize()`, which re-locked `mMutex`. Fixed by extracting `InitializeLocked()`.
- **[P0] Stale Win32 `HANDLE` & block cache corruption across LevelDB re-opens (`mod/src/lod/BedrockLevelDbReader.h/.cpp`):** `g_TlsBlockCache` keyed handles only on `fileIdx` + directory path, serving stale `.ldb` handles/blocks after LevelDB compaction and permanently caching `INVALID_HANDLE_VALUE`. Fixed with a monotonic `mReaderEpoch`, epoch-keyed cache invalidation, skipping `INVALID_HANDLE_VALUE` caching, and destructor cleanup.
- **[P0] GPU read/write race on `mArenaBuffer` during `ClearAllSections()` (`mod/src/render/HorizonRenderer.cpp`):** Removed unsynchronized `mArena.ClearAllSections()` from `OnWorldReset()` and added `DrainQueueIdle()` before `ClearAllSections()` in `RecordLodPasses()`.
- **[P0] D3D12 GPU UAF on resize (`mod/src/render/HorizonRenderer.cpp`):** Added `DrainQueueIdle()` before resetting `mLodColor`/`mLodLinearDepth`/`mLodReverseZ` in `OnBeforeResize()` and `EnsureRenderTargets()`.
- **[P1] Single-slot `mHeightClipUpload` CPU-GPU race (`mod/src/render/HorizonRenderer.cpp`):** Expanded `mHeightClipUpload` to `kFrameSlots` (4) slices indexed by `mFrameCounter % kFrameSlots`.
- **[P1] Null-pointer crash after failed `ReallocateForTier()` (`mod/src/render/HorizonRenderer.cpp`):** Assigned `mAllocatedLowVramTier` only after all 3 recreations succeed, setting `mInitialized = false` on failure.
- **[P1] Dropped arena/clipmap uploads on empty `drawList` (`HorizonRenderer.h/.cpp`, `StandaloneD3D12Hook.cpp`):** Added `outRecordedGpuWork` so Standalone mode still submits `g_SpliceList[slot]` when section or height-clipmap copies were recorded.
- **[P1] NaN/Inf & zero-vector propagation (`HorizonRenderer.cpp`, `mod/shaders/lod_terrain.hlsl`):** Sanitized all `BedrockLodFrameInputV1` floats and `sunDir` on CPU and guarded `normalize(g_SunDir)`, `normalize(L + V)`, and `normalize(moonDir + V)` in HLSL.
- **[P1] SQLite WAL read-mark pinning, unchecked `COMMIT;`, and half-open handles (`mod/src/lod/LodDatabase.cpp`):** Added `ScopedStmtReset` RAII reset on all prepared statements, checked `COMMIT;` return codes with `ROLLBACK;` on error, closed leaked `mGenDb` handles on `sqlite3_open_v2` error, and closed all handles if `sqlite3_prepare_v2` fails.
- **[P1] Cross-world `dim_0_gen.sqlite` epoch race & render-thread mutex stall (`mod/src/lod/LodManager.cpp`):** Bumped `mWorldEpoch` inside `mStateMutex` in `ApplyDetectedWorld()` / `ClearGeneratedCache()`, gated all `WorkerLoop` & `HostGenLoop` state/DB writes on `mWorldEpoch == startEpoch`, and released `mStateMutex` before `FlushPendingGenWritesLocked(true)`.
- **[P1] 64-bit integer wraparound in SSTable bounds (`mod/src/lod/BedrockLevelDbReader.cpp`):** Rewrote `idxOff`/`idxSz` and `bOff`/`bSz` checks using subtraction to prevent `uint64_t` overflow.
- **[P2 Fixed Opportunistically]:** Made `mShadowDirty` `std::atomic<bool>`, validated monotonic `colOffsets` in `LodDatabase::DecompressAndDeserialize`, fixed `data3d`/`finalizedState` LevelDB sequence ordering, and pushed `key` to `mEvictedKeys` on failed replacement in `LodGpuArena::UploadSection`.

---

## 3. Ranked P2 Post-`v1.0.0` Technical Debt

| Rank | Repo | Area | Summary |
| :--- | :--- | :--- | :--- |
| **1** | `VibrantPT` | `DIReservoir` memory bandwidth | Repack `DIReservoir` from 32 B -> 16 B (deferred intentionally past v1.0.0 ABI lock) to halve ReSTIR DI VRAM/bandwidth on 4 GB GPUs. |
| **2** | `VibrantPT` | `translucent_composite.hlsl` refraction | Bind an immutable pre-translucent HDR SRV copy (or ping-pong UAV) to re-enable multi-pixel underwater chromatic refraction with zero UAV data race. |
| **3** | `VibrantPT` | `RenderDragonSplice.cpp` pre-validation | Move all remaining `EnsureScaledResources` / `PrepareHdrTarget` / `g_RdUnpackPass.Initialize` checks ahead of command-list `Reset()` to avoid even single-frame skipped splices on mid-resize frames. |
| **4** | `BedrockLOD` | `LodManager.cpp` cache caps & upgrade coalescing | Cap `mMissingDbKeys` / `mKnownRealSections` growth during extreme long-distance travel and allow `EnqueueRealUpgradeLocked` to supersede pending generated meshes already in `mReadyUploads`. |
| **5** | `BedrockLOD` | `LodManager.cpp` vs `LodMesher.cpp` grass-side meta | Align HostWorldGen grass `meta=2u` with `LodMesher.cpp:192` (`meta == 1u`) for consistent grass-side dirt blending on generated cliff edges. |
| **6** | `BedrockInjector` | Multi-version offset database | Automate offline RVA signature extraction & CI verification against new retail Bedrock updates beyond `1.26.7101.0`. |
