#include "host/HostStageSuppressor.h"

#include <MinHook.h>
#include <Windows.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>

namespace bedrockinjector::host {
namespace {

// Verified PE key and RVAs from docs/audits/render_stage_probe_audit.txt (Minecraft Bedrock 1.26.7101.0)
constexpr const char* kVerifiedPeKey           = "6B1C57C1_149EE000";
constexpr uintptr_t   kRvaRenderChunkTerrain   = 0x4836390u;
constexpr uintptr_t   kRvaRenderStageRender    = 0x221E860u;
constexpr uintptr_t   kRvaRenderChunkBuildAo   = 0x77E0830u;
constexpr uintptr_t   kViewRenderIsShadowOff   = 0x87u; // ViewRenderData::mIsShadowPass

using FnRenderChunkTerrain = void(__fastcall*)(void* screenCtx, const void* renderChunkSpan);
using FnRenderStageRender  = void(__fastcall*)(void* thisStage, void* frameRenderObj, void* viewRenderObj);
using FnRenderChunkBuildAo = void(__fastcall*)(
    void* self, void* renderChunkGeometry, uint8_t transparentLeaves,
    int32_t lightingType, uint8_t forExport, const void* lightingModelCapabilities
);

FnRenderChunkTerrain g_OrigRenderChunkTerrain = nullptr;
FnRenderStageRender  g_OrigRenderStageRender  = nullptr;
FnRenderChunkBuildAo g_OrigRenderChunkBuildAo = nullptr;

std::mutex            g_InitMutex;
uintptr_t             g_ModuleBase = 0u;
bool                  g_PeKeyVerified = false;
HostStageLogFn        g_LogFn = nullptr;
HostSehFn             g_BeginSeh = nullptr;
HostSehFn             g_EndSeh = nullptr;

std::atomic<uint32_t> g_SkipFlags{ 0u };
std::atomic<uint32_t> g_HooksActiveMask{ 0u };
std::atomic<uint64_t> g_TerrainBatchesSkipped{ 0ull };
std::atomic<uint64_t> g_ShadowBatchesSkipped{ 0ull };
std::atomic<uint64_t> g_StageRenderCalls{ 0ull };
std::atomic<uint64_t> g_AoOverridesApplied{ 0ull };

thread_local uint32_t tl_ExplicitShadowPass = 0u;
thread_local uint32_t tl_StageShadowPass    = 0u;

void LogLine(const char* lvl, const char* fmt, ...) noexcept {
    if (g_LogFn == nullptr) return;
    char buf[512]{};
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_LogFn(lvl, buf);
}

bool TryReadIsShadowPassSafe(const void* viewRenderObj, uint8_t& outShadow) noexcept {
    outShadow = 0u;
    const uintptr_t addr = reinterpret_cast<uintptr_t>(viewRenderObj);
    if (addr < 0x10000ull || addr >= 0x00007FFFFFFFFFFFull) return false;
    bool ok = false;
    __try {
        if (g_BeginSeh != nullptr) g_BeginSeh();
        const auto* p = reinterpret_cast<const uint8_t*>(addr + kViewRenderIsShadowOff);
        outShadow = (*p != 0u) ? 1u : 0u;
        ok = true;
        if (g_EndSeh != nullptr) g_EndSeh();
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        if (g_EndSeh != nullptr) g_EndSeh();
        outShadow = 0u;
        ok = false;
    }
    return ok;
}

void __fastcall DetourRenderChunkTerrain(void* screenCtx, const void* renderChunkSpan) {
    const uint32_t flags = g_SkipFlags.load(std::memory_order_acquire);
    if ((flags & HOST_SKIP_NATIVE_TERRAIN) != 0u) {
        g_TerrainBatchesSkipped.fetch_add(1ull, std::memory_order_relaxed);
        return;
    }
    if ((flags & HOST_SKIP_SHADOW_CASCADES) != 0u &&
        (tl_ExplicitShadowPass != 0u || tl_StageShadowPass != 0u)) {
        g_ShadowBatchesSkipped.fetch_add(1ull, std::memory_order_relaxed);
        return;
    }
    if (g_OrigRenderChunkTerrain != nullptr) {
        g_OrigRenderChunkTerrain(screenCtx, renderChunkSpan);
    }
}

void __fastcall DetourRenderStageRender(void* thisStage, void* frameRenderObj, void* viewRenderObj) {
    g_StageRenderCalls.fetch_add(1ull, std::memory_order_relaxed);
    const uint32_t prevStageShadow = tl_StageShadowPass;
    const uint32_t flags = g_SkipFlags.load(std::memory_order_acquire);
    if ((flags & (HOST_SKIP_SHADOW_CASCADES | HOST_SKIP_DEAD_VV_STAGES)) != 0u && viewRenderObj != nullptr) {
        uint8_t isShadow = 0u;
        if (TryReadIsShadowPassSafe(viewRenderObj, isShadow)) {
            tl_StageShadowPass = static_cast<uint32_t>(isShadow);
        }
    }
    if (g_OrigRenderStageRender != nullptr) {
        g_OrigRenderStageRender(thisStage, frameRenderObj, viewRenderObj);
    }
    tl_StageShadowPass = prevStageShadow;
}

void __fastcall DetourHostRenderChunkBuildAo(
    void* self, void* renderChunkGeometry, uint8_t transparentLeaves,
    int32_t lightingType, uint8_t forExport, const void* lightingModelCapabilities
) {
    int32_t effectiveLighting = lightingType;
    if ((g_SkipFlags.load(std::memory_order_acquire) & HOST_DISABLE_BAKED_VERTEX_AO) != 0u && lightingType == 2) {
        effectiveLighting = 1; // Flat lighting: strips corner AO while preserving biome tint + UV1 lightmap
        g_AoOverridesApplied.fetch_add(1ull, std::memory_order_relaxed);
    }
    if (g_OrigRenderChunkBuildAo != nullptr) {
        g_OrigRenderChunkBuildAo(self, renderChunkGeometry, transparentLeaves, effectiveLighting, forExport, lightingModelCapabilities);
    }
}

bool HasPatchedPrologue(const void* target) noexcept {
    if (target == nullptr) return true;
    const auto* bytes = static_cast<const uint8_t*>(target);
    // MinHook installs a 5-byte rel32 JMP (0xE9) or FF 25 indirect JMP at entry
    return bytes[0] == 0xE9u || (bytes[0] == 0xFFu && bytes[1] == 0x25u);
}

} // namespace

HostStageSuppressor& HostStageSuppressor::Instance() noexcept {
    static HostStageSuppressor sInstance;
    return sInstance;
}

void HostStageSuppressor::Initialize(
    uintptr_t          moduleBase,
    const std::string& peKey,
    HostStageLogFn     logFn,
    HostSehFn          beginSehFn,
    HostSehFn          endSehFn
) noexcept {
    std::lock_guard<std::mutex> lk(g_InitMutex);
    g_ModuleBase = moduleBase;
    g_LogFn      = logFn;
    g_BeginSeh   = beginSehFn;
    g_EndSeh     = endSehFn;
    g_PeKeyVerified = (moduleBase != 0u && peKey == kVerifiedPeKey);

    if (!g_PeKeyVerified) {
        LogLine("WARN", "[HostStageV3] PE key mismatch (%s != %s); CPU stage suppression hooks disabled (fail-safe)",
                peKey.c_str(), kVerifiedPeKey);
        return;
    }

    uint32_t activeMask = g_HooksActiveMask.load(std::memory_order_relaxed);

    // 1. RenderChunkTerrain submission helper (RVA 0x4836390) — zero collision with VibrantPT/BedrockLOD
    void* terrainTarget = reinterpret_cast<void*>(g_ModuleBase + kRvaRenderChunkTerrain);
    if ((activeMask & HOST_STAGE_HOOK_TERRAIN_SUBMIT) == 0u) {
        if (MH_CreateHook(terrainTarget, reinterpret_cast<void*>(&DetourRenderChunkTerrain),
                          reinterpret_cast<void**>(&g_OrigRenderChunkTerrain)) == MH_OK &&
            MH_EnableHook(terrainTarget) == MH_OK) {
            activeMask |= HOST_STAGE_HOOK_TERRAIN_SUBMIT;
            LogLine("INFO", "[HostStageV3] Hooked RenderChunkTerrain @ 0x%llX",
                    static_cast<unsigned long long>(kRvaRenderChunkTerrain));
        } else {
            LogLine("WARN", "[HostStageV3] Failed to hook RenderChunkTerrain @ 0x%llX",
                    static_cast<unsigned long long>(kRvaRenderChunkTerrain));
        }
    }

    // 2. RenderStage::render (RVA 0x221E860) — zero collision with VibrantPT/BedrockLOD
    void* stageTarget = reinterpret_cast<void*>(g_ModuleBase + kRvaRenderStageRender);
    if ((activeMask & HOST_STAGE_HOOK_RENDER_STAGE) == 0u) {
        if (MH_CreateHook(stageTarget, reinterpret_cast<void*>(&DetourRenderStageRender),
                          reinterpret_cast<void**>(&g_OrigRenderStageRender)) == MH_OK &&
            MH_EnableHook(stageTarget) == MH_OK) {
            activeMask |= HOST_STAGE_HOOK_RENDER_STAGE;
            LogLine("INFO", "[HostStageV3] Hooked RenderStage::render @ 0x%llX",
                    static_cast<unsigned long long>(kRvaRenderStageRender));
        } else {
            LogLine("WARN", "[HostStageV3] Failed to hook RenderStage::render @ 0x%llX",
                    static_cast<unsigned long long>(kRvaRenderStageRender));
        }
    }

    g_HooksActiveMask.store(activeMask, std::memory_order_release);
}

void HostStageSuppressor::TryInstallBuildAoFallbackLocked() noexcept {
    if (!g_PeKeyVerified || g_ModuleBase == 0u) return;
    if ((g_HooksActiveMask.load(std::memory_order_acquire) & HOST_STAGE_HOOK_BUILD_AO) != 0u) return;
    // Never collide with VibrantPT's StandaloneChunkStreamer::DetourRenderChunkBuilderBuildAo
    if (::GetModuleHandleW(L"VibrantPT.dll") != nullptr) return;
    void* aoTarget = reinterpret_cast<void*>(g_ModuleBase + kRvaRenderChunkBuildAo);
    if (HasPatchedPrologue(aoTarget)) return;

    if (MH_CreateHook(aoTarget, reinterpret_cast<void*>(&DetourHostRenderChunkBuildAo),
                      reinterpret_cast<void**>(&g_OrigRenderChunkBuildAo)) == MH_OK &&
        MH_EnableHook(aoTarget) == MH_OK) {
        g_HooksActiveMask.fetch_or(HOST_STAGE_HOOK_BUILD_AO, std::memory_order_release);
        LogLine("INFO", "[HostStageV3] Installed standalone RenderChunkBuilder::build_ao fallback @ 0x%llX",
                static_cast<unsigned long long>(kRvaRenderChunkBuildAo));
    }
}

uint32_t HostStageSuppressor::SetPassSkipFlags(uint32_t mask) noexcept {
    constexpr uint32_t kValidMask =
        HOST_SKIP_SHADOW_CASCADES |
        HOST_SKIP_DEAD_VV_STAGES |
        HOST_DISABLE_BAKED_VERTEX_AO |
        HOST_SKIP_NATIVE_TERRAIN;
    const uint32_t clean = mask & kValidMask;
    if ((clean & HOST_DISABLE_BAKED_VERTEX_AO) != 0u) {
        std::lock_guard<std::mutex> lk(g_InitMutex);
        TryInstallBuildAoFallbackLocked();
    }
    const uint32_t prev = g_SkipFlags.exchange(clean, std::memory_order_acq_rel);
    if (prev != clean) {
        LogLine("INFO", "[HostStageV3] PassSkipFlags updated: 0x%X -> 0x%X (hooks=0x%X)",
                prev, clean, g_HooksActiveMask.load(std::memory_order_acquire));
    }
    return prev;
}

uint32_t HostStageSuppressor::GetPassSkipFlags() const noexcept {
    return g_SkipFlags.load(std::memory_order_acquire);
}

void HostStageSuppressor::NotifyShadowPassState(uint32_t isShadowPass) noexcept {
    tl_ExplicitShadowPass = (isShadowPass != 0u) ? 1u : 0u;
}

int32_t HostStageSuppressor::GetStats(BedrockHostStageStatsV3* outStats) const noexcept {
    if (outStats == nullptr) return 0;
    std::memset(outStats, 0, sizeof(*outStats));
    outStats->structSize            = sizeof(BedrockHostStageStatsV3);
    outStats->activeSkipFlags       = g_SkipFlags.load(std::memory_order_acquire);
    outStats->hooksActiveMask       = g_HooksActiveMask.load(std::memory_order_acquire);
    outStats->terrainBatchesSkipped = g_TerrainBatchesSkipped.load(std::memory_order_relaxed);
    outStats->shadowBatchesSkipped  = g_ShadowBatchesSkipped.load(std::memory_order_relaxed);
    outStats->stageRenderCalls      = g_StageRenderCalls.load(std::memory_order_relaxed);
    outStats->aoOverridesApplied    = g_AoOverridesApplied.load(std::memory_order_relaxed);
    return 1;
}

} // namespace bedrockinjector::host
