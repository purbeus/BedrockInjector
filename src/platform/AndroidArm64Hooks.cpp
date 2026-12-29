#include "platform/AndroidArm64Hooks.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>

#ifndef _WIN32
#include <dlfcn.h>
#include <elf.h>
#include <unistd.h>
#endif

#ifdef __ANDROID__
#include <android/log.h>
#endif

namespace bedrockinjector::platform {
namespace {

void LogPlatform(const char* level, const char* msg) noexcept {
#ifdef __ANDROID__
    int prio = ANDROID_LOG_INFO;
    if (level && std::strcmp(level, "ERROR") == 0) prio = ANDROID_LOG_ERROR;
    else if (level && std::strcmp(level, "WARN") == 0) prio = ANDROID_LOG_WARN;
    __android_log_print(prio, "BedrockInjector", "%s", msg ? msg : "");
#else
    std::fprintf(stderr, "[BedrockInjector][%s] %s\n", level ? level : "INFO", msg ? msg : "");
#endif
}

struct AobToken {
    uint8_t value    = 0u;
    bool    wildcard = false;
};

bool ParseAobPattern(const char* pattern, std::vector<AobToken>& outTokens) noexcept {
    outTokens.clear();
    if (!pattern || !*pattern) return false;
    if (std::strstr(pattern, "PENDING_") != nullptr) return false;

    const char* p = pattern;
    while (*p) {
        while (*p && std::isspace(static_cast<unsigned char>(*p))) ++p;
        if (!*p) break;

        if (*p == '?') {
            while (*p == '?') ++p;
            outTokens.push_back(AobToken{ 0u, true });
        } else {
            if (!std::isxdigit(static_cast<unsigned char>(p[0])) ||
                !std::isxdigit(static_cast<unsigned char>(p[1]))) {
                return false;
            }
            char hex[3]{ p[0], p[1], '\0' };
            outTokens.push_back(AobToken{ static_cast<uint8_t>(std::strtoul(hex, nullptr, 16)), false });
            p += 2;
        }
    }
    return !outTokens.empty();
}

std::string ExtractJsonStringField(const std::string& block, const char* key) {
    const std::string needle = std::string("\"") + key + "\"";
    const size_t kPos = block.find(needle);
    if (kPos == std::string::npos) return {};
    const size_t colon = block.find(':', kPos + needle.size());
    if (colon == std::string::npos) return {};
    size_t i = colon + 1u;
    while (i < block.size() && std::isspace(static_cast<unsigned char>(block[i]))) ++i;
    if (i >= block.size() || block[i] != '"') return {};
    ++i;
    std::string out;
    while (i < block.size() && block[i] != '"') {
        if (block[i] == '\\' && i + 1u < block.size()) {
            ++i;
        }
        out.push_back(block[i++]);
    }
    return out;
}

uintptr_t ExtractJsonHexOrIntField(const std::string& block, const char* key) {
    const std::string strVal = ExtractJsonStringField(block, key);
    if (!strVal.empty()) {
        return static_cast<uintptr_t>(std::strtoull(strVal.c_str(), nullptr, 0));
    }
    const std::string needle = std::string("\"") + key + "\"";
    const size_t kPos = block.find(needle);
    if (kPos == std::string::npos) return 0u;
    const size_t colon = block.find(':', kPos + needle.size());
    if (colon == std::string::npos) return 0u;
    size_t i = colon + 1u;
    while (i < block.size() && std::isspace(static_cast<unsigned char>(block[i]))) ++i;
    if (i >= block.size() || !std::isdigit(static_cast<unsigned char>(block[i]))) return 0u;
    return static_cast<uintptr_t>(std::strtoull(block.c_str() + i, nullptr, 0));
}

#ifndef _WIN32
// Minimal ELF64 .dynsym / .symtab lookup from the on-disk shared object file (handles hidden local symbols).
void* ResolveElf64FileSymbol(const ElfModuleInfo& mod, const char* symbolName) noexcept {
    if (!mod.found || mod.fullPath.empty() || !symbolName || !*symbolName) return nullptr;

    std::ifstream file(mod.fullPath, std::ios::in | std::ios::binary);
    if (!file.is_open()) return nullptr;

    Elf64_Ehdr ehdr{};
    file.read(reinterpret_cast<char*>(&ehdr), sizeof(ehdr));
    if (!file || std::memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 || ehdr.e_ident[EI_CLASS] != ELFCLASS64) {
        return nullptr;
    }
    if (ehdr.e_shoff == 0u || ehdr.e_shnum == 0u || ehdr.e_shentsize != sizeof(Elf64_Shdr)) {
        return nullptr;
    }

    std::vector<Elf64_Shdr> shdrs(ehdr.e_shnum);
    file.seekg(static_cast<std::streamoff>(ehdr.e_shoff), std::ios::beg);
    file.read(reinterpret_cast<char*>(shdrs.data()), static_cast<std::streamsize>(shdrs.size() * sizeof(Elf64_Shdr)));
    if (!file) return nullptr;

    // Determine lowest PT_LOAD virtual address to compute ELF bias accurately
    uintptr_t minVaddr = ~uintptr_t{ 0u };
    if (ehdr.e_phoff != 0u && ehdr.e_phnum > 0u && ehdr.e_phentsize == sizeof(Elf64_Phdr)) {
        std::vector<Elf64_Phdr> phdrs(ehdr.e_phnum);
        file.seekg(static_cast<std::streamoff>(ehdr.e_phoff), std::ios::beg);
        file.read(reinterpret_cast<char*>(phdrs.data()), static_cast<std::streamsize>(phdrs.size() * sizeof(Elf64_Phdr)));
        if (file) {
            for (const auto& ph : phdrs) {
                if (ph.p_type == PT_LOAD && ph.p_vaddr < minVaddr) {
                    minVaddr = static_cast<uintptr_t>(ph.p_vaddr);
                }
            }
        }
    }
    if (minVaddr == ~uintptr_t{ 0u }) minVaddr = 0u;
    const uintptr_t loadBias = mod.baseAddress - minVaddr;

    for (const auto& sh : shdrs) {
        if (sh.sh_type != SHT_DYNSYM && sh.sh_type != SHT_SYMTAB) continue;
        if (sh.sh_link >= shdrs.size() || sh.sh_entsize != sizeof(Elf64_Sym)) continue;

        const auto& strSh = shdrs[sh.sh_link];
        if (strSh.sh_size == 0u || strSh.sh_size > 128ull * 1024ull * 1024ull) continue;

        std::string strtab(static_cast<size_t>(strSh.sh_size), '\0');
        file.seekg(static_cast<std::streamoff>(strSh.sh_offset), std::ios::beg);
        file.read(strtab.data(), static_cast<std::streamsize>(strtab.size()));
        if (!file) continue;

        const size_t symCount = static_cast<size_t>(sh.sh_size / sizeof(Elf64_Sym));
        std::vector<Elf64_Sym> syms(symCount);
        file.seekg(static_cast<std::streamoff>(sh.sh_offset), std::ios::beg);
        file.read(reinterpret_cast<char*>(syms.data()), static_cast<std::streamsize>(syms.size() * sizeof(Elf64_Sym)));
        if (!file) continue;

        for (const auto& sym : syms) {
            if (sym.st_value == 0u || sym.st_name >= strtab.size()) continue;
            if (std::strcmp(strtab.c_str() + sym.st_name, symbolName) == 0) {
                return reinterpret_cast<void*>(loadBias + static_cast<uintptr_t>(sym.st_value));
            }
        }
    }
    return nullptr;
}
#endif

} // namespace

// ============================================================================
// AndroidArm64Hooks
// ============================================================================
AndroidArm64Hooks& AndroidArm64Hooks::Instance() noexcept {
    static AndroidArm64Hooks sInstance;
    return sInstance;
}

const char* AndroidArm64Hooks::ActiveBackendName() const noexcept {
    switch (mBackend) {
        case HookBackendKind::Dobby:      return "Dobby";
        case HookBackendKind::ShadowHook: return "ShadowHook";
        default:                          return "None";
    }
}

bool AndroidArm64Hooks::DetectHookBackend() noexcept {
#ifdef _WIN32
    mBackend = HookBackendKind::None;
    return false;
#else
    auto tryLoadDobby = [&](void* h) noexcept -> bool {
        if (!h) return false;
        auto hookFn = reinterpret_cast<PFN_DobbyHook>(::dlsym(h, "DobbyHook"));
        if (!hookFn) return false;
        mDobbyHook    = hookFn;
        mDobbyDestroy = reinterpret_cast<PFN_DobbyDestroy>(::dlsym(h, "DobbyDestroy"));
        mBackend      = HookBackendKind::Dobby;
        return true;
    };

    auto tryLoadShadow = [&](void* h) noexcept -> bool {
        if (!h) return false;
        auto hookAddr = reinterpret_cast<PFN_ShadowHookFuncAddr>(::dlsym(h, "shadowhook_hook_func_addr"));
        if (!hookAddr) return false;
        auto shadowInit = reinterpret_cast<PFN_ShadowHookInit>(::dlsym(h, "shadowhook_init"));
        mShadowHookAddr = hookAddr;
        mShadowHookSym  = reinterpret_cast<PFN_ShadowHookSymName>(::dlsym(h, "shadowhook_hook_sym_name"));
        mShadowUnhook   = reinterpret_cast<PFN_ShadowHookUnhook>(::dlsym(h, "shadowhook_unhook"));
        if (shadowInit != nullptr) {
            shadowInit(0 /* SHARED */, false);
        }
        mBackend = HookBackendKind::ShadowHook;
        return true;
    };

    // 1. Check already-linked symbols (static Dobby / ShadowHook or preloaded)
    if (tryLoadDobby(RTLD_DEFAULT)) return true;
    if (tryLoadShadow(RTLD_DEFAULT)) return true;

    // 2. Dynamically probe libdobby.so / libshadowhook.so
    if (void* hDobby = ::dlopen("libdobby.so", RTLD_LAZY)) {
        if (tryLoadDobby(hDobby)) return true;
    }
    if (void* hShadow = ::dlopen("libshadowhook.so", RTLD_LAZY)) {
        if (tryLoadShadow(hShadow)) return true;
    }

    mBackend = HookBackendKind::None;
    return false;
#endif
}

bool AndroidArm64Hooks::Initialize(const AndroidLoaderContext* ctx) noexcept {
    if (mInitialized) return true;

    DetectHookBackend();
    mMinecraftMod = FindLoadedElfModule("libminecraftpe.so");

    if (ctx != nullptr && ctx->offsetsPath != nullptr && *ctx->offsetsPath) {
        mManifest = LoadOffsetsManifest(std::filesystem::path(ctx->offsetsPath));
    } else {
        mManifest = LoadOffsetsManifest(std::filesystem::path("offsets_android_arm64.json"));
    }

    char buf[384]{};
    std::snprintf(
        buf, sizeof(buf),
        "AndroidArm64Hooks init: backend=%s, libminecraftpe.so=%s (base=0x%llX), manifest=%s (verified=%d, syms=%zu)",
        ActiveBackendName(),
        mMinecraftMod.found ? "found" : "missing",
        static_cast<unsigned long long>(mMinecraftMod.baseAddress),
        mManifest.loaded ? "loaded" : "none",
        mManifest.verified ? 1 : 0,
        mManifest.symbols.size()
    );
    LogPlatform("INFO", buf);

    mInitialized = true;
    return mMinecraftMod.found;
}

void AndroidArm64Hooks::Shutdown() noexcept {
    for (auto it = mHooks.rbegin(); it != mHooks.rend(); ++it) {
        if (it->isShadow && mShadowUnhook != nullptr && it->stubHandle != nullptr) {
            mShadowUnhook(it->stubHandle);
        } else if (!it->isShadow && mDobbyDestroy != nullptr && it->target != nullptr) {
            mDobbyDestroy(it->target);
        }
    }
    mHooks.clear();
    mInitialized = false;
}

ElfModuleInfo AndroidArm64Hooks::FindLoadedElfModule(const char* soname) noexcept {
    ElfModuleInfo info{};
    if (!soname || !*soname) return info;
    info.soname = soname;

#ifdef _WIN32
    return info;
#else
    std::ifstream maps("/proc/self/maps");
    if (!maps.is_open()) return info;

    std::string line;
    while (std::getline(maps, line)) {
        if (line.find(soname) == std::string::npos) continue;

        unsigned long long start = 0ull, end = 0ull, offset = 0ull;
        char perms[8]{};
        int pathIdx = 0;
        if (std::sscanf(line.c_str(), "%llx-%llx %7s %llx %*x:%*x %*u %n", &start, &end, perms, &offset, &pathIdx) < 4) {
            continue;
        }

        ElfSegment seg{};
        seg.start      = static_cast<uintptr_t>(start);
        seg.end        = static_cast<uintptr_t>(end);
        seg.fileOffset = static_cast<uint64_t>(offset);
        seg.readable   = (perms[0] == 'r');
        seg.writable   = (perms[1] == 'w');
        seg.executable = (perms[2] == 'x');

        if (!info.found) {
            info.found       = true;
            info.baseAddress = seg.start;
            info.endAddress  = seg.end;
            if (pathIdx > 0 && static_cast<size_t>(pathIdx) < line.size()) {
                info.fullPath = line.substr(static_cast<size_t>(pathIdx));
                while (!info.fullPath.empty() && std::isspace(static_cast<unsigned char>(info.fullPath.back()))) {
                    info.fullPath.pop_back();
                }
            }
        } else {
            if (seg.start < info.baseAddress) info.baseAddress = seg.start;
            if (seg.end > info.endAddress) info.endAddress = seg.end;
        }
        info.segments.push_back(seg);
    }
    return info;
#endif
}

void* AndroidArm64Hooks::ResolveElfSymbol(const ElfModuleInfo& mod, const char* symbolName) noexcept {
    if (!symbolName || !*symbolName) return nullptr;
#ifdef _WIN32
    (void)mod;
    return nullptr;
#else
    if (!mod.fullPath.empty()) {
        if (void* h = ::dlopen(mod.fullPath.c_str(), RTLD_LAZY | RTLD_NOLOAD)) {
            if (void* sym = ::dlsym(h, symbolName)) return sym;
        }
    }
    if (!mod.soname.empty()) {
        if (void* h = ::dlopen(mod.soname.c_str(), RTLD_LAZY | RTLD_NOLOAD)) {
            if (void* sym = ::dlsym(h, symbolName)) return sym;
        }
    }
    if (void* sym = ::dlsym(RTLD_DEFAULT, symbolName)) {
        return sym;
    }
    return ResolveElf64FileSymbol(mod, symbolName);
#endif
}

void* AndroidArm64Hooks::ScanAobInModule(const ElfModuleInfo& mod, const char* pattern) noexcept {
    if (!mod.found || !pattern || !*pattern) return nullptr;

    std::vector<AobToken> tokens;
    if (!ParseAobPattern(pattern, tokens)) return nullptr;

    const size_t patLen = tokens.size();
    for (const auto& seg : mod.segments) {
        if (!seg.readable || !seg.executable || seg.end <= seg.start) continue;
        const size_t segLen = static_cast<size_t>(seg.end - seg.start);
        if (segLen < patLen) continue;

        const auto* base = reinterpret_cast<const uint8_t*>(seg.start);
        const size_t limit = segLen - patLen;
        for (size_t i = 0; i <= limit; ++i) {
            bool match = true;
            for (size_t j = 0; j < patLen; ++j) {
                if (!tokens[j].wildcard && base[i + j] != tokens[j].value) {
                    match = false;
                    break;
                }
            }
            if (match) {
                return const_cast<uint8_t*>(base + i);
            }
        }
    }
    return nullptr;
}

void* AndroidArm64Hooks::ResolveManifestTarget(const char* logicalName) const noexcept {
    if (!logicalName || !mMinecraftMod.found) return nullptr;
    auto it = mManifest.symbols.find(logicalName);
    if (it == mManifest.symbols.end()) return nullptr;

    const auto& spec = it->second;
    if (!spec.elfSymbol.empty()) {
        if (void* p = ResolveElfSymbol(mMinecraftMod, spec.elfSymbol.c_str())) {
            return p;
        }
    }
    for (const auto& alt : spec.altSymbols) {
        if (void* p = ResolveElfSymbol(mMinecraftMod, alt.c_str())) {
            return p;
        }
    }
    if (!spec.aobPattern.empty()) {
        if (void* p = ScanAobInModule(mMinecraftMod, spec.aobPattern.c_str())) {
            return p;
        }
    }
    if (mManifest.verified && spec.rva != 0u) {
        return reinterpret_cast<void*>(mMinecraftMod.baseAddress + spec.rva);
    }
    return nullptr;
}

bool AndroidArm64Hooks::InstallHook(void* target, void* detour, void** outOriginal) noexcept {
    if (!target || !detour) return false;
    if (mBackend == HookBackendKind::Dobby && mDobbyHook != nullptr) {
        if (mDobbyHook(target, detour, outOriginal) == 0) {
            mHooks.push_back(InstalledHookRecord{ target, nullptr, false });
            return true;
        }
        return false;
    }
    if (mBackend == HookBackendKind::ShadowHook && mShadowHookAddr != nullptr) {
        void* stub = mShadowHookAddr(target, detour, outOriginal);
        if (stub != nullptr) {
            mHooks.push_back(InstalledHookRecord{ target, stub, true });
            return true;
        }
        return false;
    }
    return false;
}

bool AndroidArm64Hooks::HookSharedLibrarySymbol(const char* soname, const char* symbolName, void* detour, void** outOriginal) noexcept {
    if (!soname || !symbolName || !detour) return false;

    if (mBackend == HookBackendKind::ShadowHook && mShadowHookSym != nullptr) {
        void* stub = mShadowHookSym(soname, symbolName, detour, outOriginal);
        if (stub != nullptr) {
            mHooks.push_back(InstalledHookRecord{ nullptr, stub, true });
            return true;
        }
    }

    const ElfModuleInfo mod = FindLoadedElfModule(soname);
    void* target = ResolveElfSymbol(mod, symbolName);
    if (!target) return false;
    return InstallHook(target, detour, outOriginal);
}

bool AndroidArm64Hooks::RemoveHook(void* target) noexcept {
    if (!target) return false;
    for (auto it = mHooks.begin(); it != mHooks.end(); ++it) {
        if (it->target != target) continue;
        bool ok = false;
        if (it->isShadow && mShadowUnhook != nullptr && it->stubHandle != nullptr) {
            ok = (mShadowUnhook(it->stubHandle) == 0);
        } else if (!it->isShadow && mDobbyDestroy != nullptr) {
            ok = (mDobbyDestroy(it->target) == 0);
        }
        mHooks.erase(it);
        return ok;
    }
    return false;
}

AndroidOffsetsManifest AndroidArm64Hooks::LoadOffsetsManifest(const std::filesystem::path& path) noexcept {
    AndroidOffsetsManifest manifest{};
    std::ifstream f(path, std::ios::in | std::ios::binary);
    if (!f.is_open()) return manifest;

    std::ostringstream ss;
    ss << f.rdbuf();
    const std::string text = ss.str();
    if (text.empty()) return manifest;

    manifest.loaded   = true;
    manifest.verified = (text.find("\"verified\": true") != std::string::npos ||
                         text.find("\"verified\":true") != std::string::npos);

    const size_t symsPos = text.find("\"symbols\"");
    if (symsPos == std::string::npos) return manifest;
    const size_t braceStart = text.find('{', symsPos);
    if (braceStart == std::string::npos) return manifest;

    // Parse direct child objects inside "symbols": { "<logicalName>": { ... } }
    size_t cur = braceStart + 1u;
    int depth = 1;
    while (cur < text.size() && depth > 0) {
        while (cur < text.size() && std::isspace(static_cast<unsigned char>(text[cur]))) ++cur;
        if (cur >= text.size()) break;
        if (text[cur] == '}') { --depth; ++cur; break; }
        if (text[cur] != '"') { ++cur; continue; }

        const size_t nameEnd = text.find('"', cur + 1u);
        if (nameEnd == std::string::npos) break;
        const std::string logicalName = text.substr(cur + 1u, nameEnd - cur - 1u);

        const size_t objStart = text.find('{', nameEnd + 1u);
        if (objStart == std::string::npos) break;

        size_t p = objStart + 1u;
        int objDepth = 1;
        while (p < text.size() && objDepth > 0) {
            if (text[p] == '{') ++objDepth;
            else if (text[p] == '}') --objDepth;
            ++p;
        }
        const std::string objBody = text.substr(objStart, p - objStart);

        AndroidSymbolSpec spec{};
        spec.name       = logicalName;
        spec.elfSymbol  = ExtractJsonStringField(objBody, "elf_symbol");
        spec.aobPattern = ExtractJsonStringField(objBody, "aob_arm64");
        spec.rva        = ExtractJsonHexOrIntField(objBody, "rva");
        manifest.symbols[logicalName] = std::move(spec);

        cur = p;
        while (cur < text.size() && (text[cur] == ',' || std::isspace(static_cast<unsigned char>(text[cur])))) ++cur;
    }

    return manifest;
}

std::vector<std::filesystem::path> AndroidArm64Hooks::DiscoverWorldDirectories(const char* appDataDir) noexcept {
    std::vector<std::filesystem::path> candidates;
    auto pushUnique = [&](const std::filesystem::path& p) {
        if (p.empty()) return;
        for (const auto& existing : candidates) {
            if (existing == p) return;
        }
        candidates.push_back(p);
    };

    if (appDataDir != nullptr && *appDataDir) {
        const std::filesystem::path base(appDataDir);
        pushUnique(base / "games" / "com.mojang" / "minecraftWorlds");
        pushUnique(base / "files" / "games" / "com.mojang" / "minecraftWorlds");
    }

    // Android scoped storage, legacy sdcard, and internal sandbox paths
    pushUnique("/sdcard/Android/data/com.mojang.minecraftpe/files/games/com.mojang/minecraftWorlds");
    pushUnique("/storage/emulated/0/Android/data/com.mojang.minecraftpe/files/games/com.mojang/minecraftWorlds");
    pushUnique("/sdcard/games/com.mojang/minecraftWorlds");
    pushUnique("/storage/emulated/0/games/com.mojang/minecraftWorlds");
    pushUnique("/data/user/0/com.mojang.minecraftpe/files/games/com.mojang/minecraftWorlds");

    // Native Linux / Steam Deck mcpelauncher paths
    if (const char* xdg = std::getenv("XDG_DATA_HOME"); xdg != nullptr && *xdg) {
        pushUnique(std::filesystem::path(xdg) / "mcpelauncher" / "games" / "com.mojang" / "minecraftWorlds");
    }
    if (const char* home = std::getenv("HOME"); home != nullptr && *home) {
        const std::filesystem::path h(home);
        pushUnique(h / ".local" / "share" / "mcpelauncher" / "games" / "com.mojang" / "minecraftWorlds");
        pushUnique(h / ".var" / "app" / "io.mrarm.mcpelauncher" / "data" / "mcpelauncher" / "games" / "com.mojang" / "minecraftWorlds");
    }

    std::vector<std::filesystem::path> existingDirs;
    std::error_code ec;
    for (const auto& c : candidates) {
        if (std::filesystem::is_directory(c, ec)) {
            existingDirs.push_back(c);
        }
    }
    return existingDirs;
}

std::filesystem::path AndroidArm64Hooks::FindMostRecentWorldDir(const char* appDataDir) noexcept {
    const auto roots = DiscoverWorldDirectories(appDataDir);
    std::filesystem::path bestWorld;
    std::filesystem::file_time_type bestTime{};
    bool hasBest = false;

    std::error_code ec;
    for (const auto& root : roots) {
        for (const auto& entry : std::filesystem::directory_iterator(root, ec)) {
            if (!entry.is_directory(ec)) continue;
            const auto dbDir = entry.path() / "db";
            if (!std::filesystem::is_directory(dbDir, ec)) continue;

            const auto currentFile = dbDir / "CURRENT";
            const auto mtime = std::filesystem::exists(currentFile, ec)
                ? std::filesystem::last_write_time(currentFile, ec)
                : std::filesystem::last_write_time(dbDir, ec);
            if (ec) continue;

            if (!hasBest || mtime > bestTime) {
                bestTime  = mtime;
                bestWorld = entry.path();
                hasBest   = true;
            }
        }
    }
    return bestWorld;
}

} // namespace bedrockinjector::platform

// ============================================================================
// C-ABI Entry Seams (Zygisk / APK Loader Stub & LD_PRELOAD / mcpelauncher)
// ============================================================================
extern "C" {

BEDROCKINJECTOR_EXPORT int32_t BedrockInjector_AndroidInit(const bedrockinjector::platform::AndroidLoaderContext* ctx) {
    return bedrockinjector::platform::AndroidArm64Hooks::Instance().Initialize(ctx) ? 1 : 0;
}

BEDROCKINJECTOR_EXPORT void BedrockInjector_AndroidShutdown(void) {
    bedrockinjector::platform::AndroidArm64Hooks::Instance().Shutdown();
}

} // extern "C"

#if defined(__linux__) && !defined(BEDROCKINJECTOR_DISABLE_AUTO_CONSTRUCTOR)
__attribute__((constructor))
static void BedrockInjector_OnLibraryLoad(void) {
    bedrockinjector::platform::AndroidLoaderContext ctx{};
    ctx.structSize     = sizeof(ctx);
    ctx.abiVersion     = 1u;
#ifdef __ANDROID__
    ctx.isZygisk       = false;
    ctx.isMcpelauncher = false;
#else
    ctx.isMcpelauncher = true;
#endif
    bedrockinjector::platform::AndroidArm64Hooks::Instance().Initialize(&ctx);
}

__attribute__((destructor))
static void BedrockInjector_OnLibraryUnload(void) {
    bedrockinjector::platform::AndroidArm64Hooks::Instance().Shutdown();
}
#endif
