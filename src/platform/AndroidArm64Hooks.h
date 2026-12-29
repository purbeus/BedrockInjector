#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <unordered_map>
#include <vector>

namespace bedrockinjector::platform {

enum class HookBackendKind : uint8_t {
    None       = 0u,
    Dobby      = 1u,
    ShadowHook = 2u,
};

struct ElfSegment {
    uintptr_t   start      = 0u;
    uintptr_t   end        = 0u;
    uint64_t    fileOffset = 0ull;
    bool        readable   = false;
    bool        writable   = false;
    bool        executable = false;
};

struct ElfModuleInfo {
    bool                    found       = false;
    uintptr_t               baseAddress = 0u;
    uintptr_t               endAddress  = 0u;
    std::string             soname;
    std::string             fullPath;
    std::vector<ElfSegment> segments;
};

struct AndroidSymbolSpec {
    std::string              name;
    std::string              elfSymbol;
    std::vector<std::string> altSymbols;
    uintptr_t                rva = 0u;
    std::string              aobPattern;
};

struct AndroidOffsetsManifest {
    bool                                               loaded   = false;
    bool                                               verified = false;
    std::string                                        versionKey;
    std::unordered_map<std::string, AndroidSymbolSpec> symbols;
};

struct AndroidLoaderContext {
    uint32_t    structSize    = 0u;
    uint32_t    abiVersion    = 1u;
    const char* packageName   = nullptr; // e.g. "com.mojang.minecraftpe"
    const char* dataDir       = nullptr; // App sandbox files dir
    const char* offsetsPath   = nullptr; // Path to offsets_android_arm64.json
    bool        isZygisk      = false;
    bool        isMcpelauncher = false;
};

/// ARM64 Dobby / ShadowHook + ELF /proc/self/maps + Android world discovery manager.
class AndroidArm64Hooks {
public:
    static AndroidArm64Hooks& Instance() noexcept;

    /// Initializes hook backend (Dobby -> ShadowHook dynamic discovery) and locates libminecraftpe.so.
    bool Initialize(const AndroidLoaderContext* ctx = nullptr) noexcept;
    void Shutdown() noexcept;

    [[nodiscard]] bool IsInitialized() const noexcept { return mInitialized; }
    [[nodiscard]] HookBackendKind ActiveBackend() const noexcept { return mBackend; }
    [[nodiscard]] const char* ActiveBackendName() const noexcept;
    [[nodiscard]] const ElfModuleInfo& MinecraftModule() const noexcept { return mMinecraftMod; }

    /// Parses /proc/self/maps to locate a loaded shared object by basename or substring (e.g. "libminecraftpe.so").
    static ElfModuleInfo FindLoadedElfModule(const char* soname) noexcept;

    /// Resolves a symbol in a loaded ELF module via dlopen(RTLD_NOLOAD)+dlsym, with ELF64 .dynsym/.symtab fallback.
    static void* ResolveElfSymbol(const ElfModuleInfo& mod, const char* symbolName) noexcept;

    /// Scans readable executable segments of an ELF module for a hex AOB pattern (e.g. "FD 7B ?? A9").
    static void* ScanAobInModule(const ElfModuleInfo& mod, const char* pattern) noexcept;

    /// Resolves a target from the loaded offsets_android_arm64.json manifest (ELF symbol -> alt symbols -> AOB -> RVA).
    [[nodiscard]] void* ResolveManifestTarget(const char* logicalName) const noexcept;

    /// Installs an inline ARM64 detour via Dobby or ShadowHook.
    bool InstallHook(void* target, void* detour, void** outOriginal) noexcept;

    /// Resolves a symbol in a named shared library (e.g. "libEGL.so", "eglSwapBuffers") and hooks it.
    bool HookSharedLibrarySymbol(const char* soname, const char* symbolName, void* detour, void** outOriginal) noexcept;

    /// Removes a previously installed hook (where supported by active backend).
    bool RemoveHook(void* target) noexcept;

    /// Loads offsets_android_arm64.json symbol/AOB definitions.
    static AndroidOffsetsManifest LoadOffsetsManifest(const std::filesystem::path& path) noexcept;

    /// Discovers Minecraft Bedrock world root directories on Android & Linux mcpelauncher
    /// (games/com.mojang/minecraftWorlds across scoped storage, legacy sdcard, app sandbox, and XDG data).
    static std::vector<std::filesystem::path> DiscoverWorldDirectories(const char* appDataDir = nullptr) noexcept;

    /// Returns the most recently modified world folder containing a db/ LevelDB directory, if any.
    static std::filesystem::path FindMostRecentWorldDir(const char* appDataDir = nullptr) noexcept;

private:
    AndroidArm64Hooks() = default;

    struct InstalledHookRecord {
        void* target      = nullptr;
        void* stubHandle  = nullptr; // ShadowHook unhook handle (nullptr for Dobby)
        bool  isShadow    = false;
    };

    bool DetectHookBackend() noexcept;

    using PFN_DobbyHook    = int (*)(void* address, void* fakeFunc, void** outOrigFunc);
    using PFN_DobbyDestroy = int (*)(void* address);

    using PFN_ShadowHookInit       = int (*)(int mode, bool debuggable);
    using PFN_ShadowHookFuncAddr   = void* (*)(void* funcAddr, void* newAddr, void** origAddr);
    using PFN_ShadowHookSymName    = void* (*)(const char* libName, const char* symName, void* newAddr, void** origAddr);
    using PFN_ShadowHookUnhook     = int (*)(void* stub);

    bool                             mInitialized = false;
    HookBackendKind                  mBackend     = HookBackendKind::None;
    ElfModuleInfo                    mMinecraftMod{};
    AndroidOffsetsManifest           mManifest{};
    std::vector<InstalledHookRecord> mHooks;

    PFN_DobbyHook                    mDobbyHook       = nullptr;
    PFN_DobbyDestroy                 mDobbyDestroy    = nullptr;
    PFN_ShadowHookFuncAddr           mShadowHookAddr  = nullptr;
    PFN_ShadowHookSymName            mShadowHookSym   = nullptr;
    PFN_ShadowHookUnhook             mShadowUnhook    = nullptr;
};

} // namespace bedrockinjector::platform

// ============================================================================
// C-ABI Entry Seams for Zygisk / APK Loader Stub & LD_PRELOAD / mcpelauncher
// ============================================================================
#ifdef __cplusplus
extern "C" {
#endif

#if defined(__GNUC__) || defined(__clang__)
#define BEDROCKINJECTOR_EXPORT __attribute__((visibility("default")))
#else
#define BEDROCKINJECTOR_EXPORT __declspec(dllexport)
#endif

BEDROCKINJECTOR_EXPORT int32_t BedrockInjector_AndroidInit(const bedrockinjector::platform::AndroidLoaderContext* ctx);
BEDROCKINJECTOR_EXPORT void    BedrockInjector_AndroidShutdown(void);

#ifdef __cplusplus
}
#endif
