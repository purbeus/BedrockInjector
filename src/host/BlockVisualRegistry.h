#pragma once

#include "host/BedrockHostApiV1.h"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace bedrockinjector::host {

struct RegistrySnapshot {
    uint32_t                                                    epoch = 1u;
    uint32_t                                                    packCount = 0u;
    uint32_t                                                    userPackCount = 0u;
    bool                                                        hasGrassColormap = false;
    bool                                                        hasFoliageColormap = false;
    std::unordered_map<std::string, BedrockHostBlockVisualV2>   blockByShortName;
    std::unordered_map<uint16_t, BedrockHostBiomeVisualV2>      biomeById;
    std::unordered_map<std::string, uint32_t>                   cutoutMaskByStem;
    std::vector<uint32_t>                                       packedCutoutMasks; // 8 words/mask, mask 0 = all-ones
    uint32_t                                                    cutoutMaskCount = 1u;
};

// Thread-safe, immutable-snapshot active resource-pack visual registry.
// Scans vanilla .brarchive + global_resource_packs.json + world_resource_packs.json
// off-thread and publishes a lock-free readable snapshot for BedrockLOD & VibrantPT.
class BlockVisualRegistry {
public:
    static BlockVisualRegistry& Instance() noexcept;

    using LogFn = void (*)(const char* level, const char* msg);

    void InitializeAsync(LogFn logFn) noexcept;
    void NotifyActiveWorldPath(const wchar_t* worldDirPath) noexcept;

    [[nodiscard]] uint32_t Epoch() const noexcept { return mEpoch.load(std::memory_order_acquire); }
    [[nodiscard]] std::shared_ptr<const RegistrySnapshot> GetSnapshot() const noexcept;

    bool     QueryBlockVisualByName(std::string_view fullName, BedrockHostBlockVisualV2& outVis) const noexcept;
    bool     QueryBiomeVisualById(uint16_t biomeId, BedrockHostBiomeVisualV2& outVis) const noexcept;
    bool     GetCutoutMaskBuffer(const uint32_t** outWords, uint32_t* outWordCount, uint32_t* outMaskCount) const noexcept;
    uint32_t LookupCutoutMaskId(std::string_view shortName) const noexcept;

    // Helper for HostRuntime's surface classifier to fetch exact pack-resolved block/biome colors
    [[nodiscard]] uint32_t ResolveBlockTopRgb(std::string_view shortName, uint32_t fallbackRgb) const noexcept;
    [[nodiscard]] uint32_t ResolveBlockSideRgb(std::string_view shortName, uint32_t fallbackRgb) const noexcept;

private:
    BlockVisualRegistry() = default;

    void RebuildSync(const std::filesystem::path& worldDir) noexcept;

    mutable std::mutex                                     mSnapMutex;
    std::shared_ptr<const RegistrySnapshot>                mSnapshot;
    mutable std::vector<std::shared_ptr<const RegistrySnapshot>> mPinnedCutoutSnapshots;
    std::atomic<uint32_t>                   mEpoch{ 0u };
    std::atomic<bool>                       mInitStarted{ false };
    std::wstring                            mLastWorldDir;
    LogFn                                   mLogFn = nullptr;
};

} // namespace bedrockinjector::host
