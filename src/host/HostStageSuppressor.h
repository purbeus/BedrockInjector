#pragma once

#include "host/BedrockHostApiV3.h"

#include <cstdint>
#include <string>

namespace bedrockinjector::host {

using HostStageLogFn = void (*)(const char* level, const char* msg);
using HostSehFn      = void (*)(void);

// PE-key-guarded CPU-side render stage suppressor for BedrockHostApiV3.
// Installs MinHook detours strictly on verified, zero-collision retail RVAs:
//   - 0x4836390 RenderChunkTerrain submission helper (zero collision with VibrantPT/BedrockLOD)
//   - 0x221E860 RenderStage::render (zero collision with VibrantPT/BedrockLOD)
//   - 0x77E0830 RenderChunkBuilder::build_ao (installed lazily ONLY when VibrantPT.dll is absent)
class HostStageSuppressor {
public:
    static HostStageSuppressor& Instance() noexcept;

    void Initialize(
        uintptr_t          moduleBase,
        const std::string& peKey,
        HostStageLogFn     logFn,
        HostSehFn          beginSehFn,
        HostSehFn          endSehFn
    ) noexcept;

    uint32_t SetPassSkipFlags(uint32_t mask) noexcept;
    uint32_t GetPassSkipFlags() const noexcept;
    void     NotifyShadowPassState(uint32_t isShadowPass) noexcept;
    int32_t  GetStats(BedrockHostStageStatsV3* outStats) const noexcept;

private:
    HostStageSuppressor() = default;
    void TryInstallBuildAoFallbackLocked() noexcept;
};

} // namespace bedrockinjector::host
