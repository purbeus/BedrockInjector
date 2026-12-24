// BedrockInjector.dll — Priority-5 Shared In-Process Host Runtime (BedrockHostApiV1)
// Provides verified retail Bedrock 1.26.7101.0 (6B1C57C1_149EE000) LevelData metadata and
// 1:1 Mojang OverworldGeneratorMultinoise + MultinoiseBiomeSource terrain/biome sampling
// with ZERO MinHook collisions against VibrantPT.dll (priority 10) and BedrockLOD.dll (priority 20).

#include "host/BedrockHostApiV1.h"

#include <MinHook.h>
#include <Windows.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace bedrockinjector::host {
namespace {

struct HostOffsets {
    bool      verified = false;
    uintptr_t moduleBase = 0u;
    std::string peKey;

    uintptr_t rvaOwGenCtor = 0u;
    uintptr_t rvaOwGenDtor = 0u;
    uintptr_t rvaOwGenPrelimSurf = 0u;
    uintptr_t rvaLevelDataGetValue = 0u;
    uintptr_t rvaGenKey = 0u;
    uintptr_t rvaSpawnKey = 0u;

    uint32_t dimLevel = 192u;
    uint32_t dimWorldGenerator = 480u;
    uint32_t dimGetDimIdVidx = 3u;
    uint32_t levelGetSeed32Vidx = 135u;
    uint32_t levelGetSeed64Vidx = 136u;
    uint32_t levelGetLevelDataVidx = 174u;
    uint32_t levelDataLevelName = 688u;
    uint32_t levelDataFlatOptions = 976u;
    uint32_t levelDataFastGenVal = 1584u;
    uint32_t levelDataFastGenFlag = 1588u;
    uint32_t owGenPrelimSubobjOffset = 112u;
    uint32_t owGenPrelimSurfVidx = 1u;
    uint32_t owGenGetBiomeSourceVidx = 49u;
    uint32_t biomeSourceGetBiomeVidx = 12u;
    uint32_t biomeIdOffset = 360u;
    uint32_t biomeNameOffset = 408u;
};

struct FlatLayerSpec {
    std::string blockName;
    int32_t     count = 1;
};

HMODULE               g_SelfModule = nullptr;
std::filesystem::path g_DllDir;
std::filesystem::path g_LogsDir;
std::mutex            g_LogMutex;
FILE*                 g_LogFile = nullptr;
PVOID                 g_VehHandle = nullptr;
HostOffsets           g_Off{};

thread_local int g_HostSehProbeDepth = 0;

SRWLOCK               g_GenLock = SRWLOCK_INIT;
void*                 g_OwGenPtr = nullptr;
const void*           g_OwBiomeSrcPtr = nullptr;
void*                 g_ServerLevelPtr = nullptr;

void*                 g_ClientDimPtr = nullptr;
void*                 g_ClientLevelPtr = nullptr;
std::atomic<int32_t>  g_ActiveDimId{ -1 };
std::atomic<bool>     g_WorldActive{ false };
std::atomic<uint64_t> g_WorldEpoch{ 1ull };
std::atomic<bool>     g_Initialized{ false };

// Cached flat-world info parsed from FlatWorldLayers JSON (optional)
std::mutex            g_MetaCacheMutex;
BedrockHostWorldMetaV1 g_CachedMeta{};
bool                  g_HasCachedMeta = false;

using FnOwGenCtor = void* (__fastcall*)(void* self, void* dim, uint64_t seed, void* biomeReg);
using FnOwGenDtor = void* (__fastcall*)(void* self, uint32_t flags);
FnOwGenCtor g_OrigOwGenCtor = nullptr;
FnOwGenDtor g_OrigOwGenDtor = nullptr;

using FnRtlDllShutdownInProgress = BOOLEAN(NTAPI*)(void);

bool IsProcessTerminating() noexcept {
    static FnRtlDllShutdownInProgress sFn = []() -> FnRtlDllShutdownInProgress {
        HMODULE nt = ::GetModuleHandleW(L"ntdll.dll");
        return nt ? reinterpret_cast<FnRtlDllShutdownInProgress>(::GetProcAddress(nt, "RtlDllShutdownInProgress")) : nullptr;
    }();
    return sFn != nullptr && sFn() != 0;
}

bool IsReadableUserMemory(const void* ptr, size_t bytes, size_t alignMask = 0u) noexcept {
    const uintptr_t addr = reinterpret_cast<uintptr_t>(ptr);
    if (addr < 0x10000ull || addr >= 0x00007FFFFFFFFFFFull) return false;
    if ((addr & alignMask) != 0u) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (::VirtualQuery(ptr, &mbi, sizeof(mbi)) == 0u) return false;
    if (mbi.State != MEM_COMMIT) return false;
    const DWORD p = mbi.Protect & 0xFFu;
    const bool okProt = (p == PAGE_READONLY || p == PAGE_READWRITE || p == PAGE_WRITECOPY ||
                         p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY);
    if (!okProt || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0u) return false;
    const uintptr_t end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    return (addr + bytes) <= end;
}

void InitDirectories() noexcept {
    wchar_t buf[MAX_PATH]{};
    const DWORD n = ::GetModuleFileNameW(g_SelfModule, buf, MAX_PATH);
    g_DllDir = (n > 0u) ? std::filesystem::path(buf).parent_path() : std::filesystem::current_path();
    std::error_code ec;
    // Prefer <dll_dir>\logs when staged at BedrockRuntime\BedrockInjector.dll, else ..\logs if inside subdir
    const auto localLogs = g_DllDir / L"logs";
    const auto parentLogs = g_DllDir.parent_path() / L"logs";
    if (std::filesystem::is_directory(localLogs, ec)) {
        g_LogsDir = localLogs;
    } else if (std::filesystem::is_directory(parentLogs, ec)) {
        g_LogsDir = parentLogs;
    } else {
        g_LogsDir = localLogs;
        std::filesystem::create_directories(g_LogsDir, ec);
    }
}

void LogFmt(const char* lvl, const char* fmt, ...) noexcept {
    std::lock_guard<std::mutex> lk(g_LogMutex);
    if (g_LogFile == nullptr && !g_LogsDir.empty()) {
        const auto p = g_LogsDir / L"bedrockinjector_host.log";
        _wfopen_s(&g_LogFile, p.c_str(), L"w");
    }
    if (g_LogFile == nullptr) return;
    SYSTEMTIME st{};
    ::GetLocalTime(&st);
    std::fprintf(g_LogFile, "[%02u:%02u:%02u.%03u][%s] ",
                 st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, lvl);
    va_list ap;
    va_start(ap, fmt);
    std::vfprintf(g_LogFile, fmt, ap);
    va_end(ap);
    std::fputc('\n', g_LogFile);
    std::fflush(g_LogFile);
}

LONG CALLBACK HostVehHandler(PEXCEPTION_POINTERS ep) noexcept {
    if (g_HostSehProbeDepth > 0) return EXCEPTION_CONTINUE_SEARCH;
    if (ep == nullptr || ep->ExceptionRecord == nullptr) return EXCEPTION_CONTINUE_SEARCH;
    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_ILLEGAL_INSTRUCTION ||
        code == EXCEPTION_STACK_OVERFLOW || code == 0xC0000409u) {
        HMODULE mod = nullptr;
        ::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                             reinterpret_cast<LPCWSTR>(ep->ExceptionRecord->ExceptionAddress), &mod);
        if (mod == g_SelfModule) {
            const uintptr_t rel = reinterpret_cast<uintptr_t>(ep->ExceptionRecord->ExceptionAddress) -
                                  reinterpret_cast<uintptr_t>(g_SelfModule);
            LogFmt("CRASH", "Unhandled exception 0x%08lX at BedrockInjector.dll+0x%llX",
                   code, static_cast<unsigned long long>(rel));
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

bool ComputeHostPeKey(uintptr_t& outBase, std::string& outKey) noexcept {
    HMODULE exe = ::GetModuleHandleW(nullptr);
    if (exe == nullptr) return false;
    outBase = reinterpret_cast<uintptr_t>(exe);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(exe);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        reinterpret_cast<const uint8_t*>(exe) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%08X_%08X",
                  static_cast<unsigned>(nt->FileHeader.TimeDateStamp),
                  static_cast<unsigned>(nt->OptionalHeader.SizeOfImage));
    outKey = buf;
    return true;
}

std::string ReadFileUtf8(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) return {};
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

bool ParseHexField(const std::string& blk, const char* key, uintptr_t& outVal) {
    const std::string needle = std::string("\"") + key + "\"";
    size_t pos = blk.find(needle);
    if (pos == std::string::npos) return false;
    pos = blk.find(':', pos + needle.size());
    if (pos == std::string::npos) return false;
    pos = blk.find_first_not_of(" \t\r\n\"", pos + 1u);
    if (pos == std::string::npos) return false;
    char* endp = nullptr;
    const unsigned long long v = std::strtoull(blk.c_str() + pos, &endp, 0);
    if (endp == blk.c_str() + pos) return false;
    outVal = static_cast<uintptr_t>(v);
    return true;
}

bool ParseU32Field(const std::string& blk, const char* key, uint32_t& outVal) {
    uintptr_t v = 0u;
    if (!ParseHexField(blk, key, v)) return false;
    outVal = static_cast<uint32_t>(v);
    return true;
}

bool LoadHostOffsets() {
    if (!ComputeHostPeKey(g_Off.moduleBase, g_Off.peKey)) return false;

    std::vector<std::filesystem::path> cands = {
        g_DllDir / L"offsets.json",
        g_DllDir / L"BedrockInjector" / L"offsets.json",
        g_DllDir.parent_path() / L"offsets.json",
    };
    std::string txt;
    std::filesystem::path usedPath;
    for (const auto& p : cands) {
        txt = ReadFileUtf8(p);
        if (!txt.empty()) { usedPath = p; break; }
    }
    if (txt.empty()) {
        LogFmt("WARN", "[HostOffsets] offsets.json not found near %ls; PE=%s", g_DllDir.c_str(), g_Off.peKey.c_str());
        return false;
    }

    const std::string peNeedle = "\"" + g_Off.peKey + "\"";
    const size_t pePos = txt.find(peNeedle);
    if (pePos == std::string::npos) {
        LogFmt("WARN", "[HostOffsets] PE key %s not present in %ls", g_Off.peKey.c_str(), usedPath.c_str());
        return false;
    }
    const size_t braceStart = txt.find('{', pePos + peNeedle.size());
    if (braceStart == std::string::npos) return false;
    int depth = 0;
    size_t braceEnd = braceStart;
    for (; braceEnd < txt.size(); ++braceEnd) {
        if (txt[braceEnd] == '{') ++depth;
        else if (txt[braceEnd] == '}') {
            if (--depth == 0) break;
        }
    }
    const std::string blk = txt.substr(braceStart, braceEnd - braceStart + 1u);

    ParseHexField(blk, "OverworldGeneratorMultinoise::ctor", g_Off.rvaOwGenCtor);
    ParseHexField(blk, "OverworldGeneratorMultinoise::dtor", g_Off.rvaOwGenDtor);
    ParseHexField(blk, "OverworldGeneratorMultinoise::getPreliminarySurfaceLevel", g_Off.rvaOwGenPrelimSurf);
    ParseHexField(blk, "LevelData::_getValue", g_Off.rvaLevelDataGetValue);
    ParseHexField(blk, "LevelData::sGeneratorKey", g_Off.rvaGenKey);
    ParseHexField(blk, "LevelData::sSpawnPosKey", g_Off.rvaSpawnKey);

    ParseU32Field(blk, "dimLevel", g_Off.dimLevel);
    ParseU32Field(blk, "dimWorldGenerator", g_Off.dimWorldGenerator);
    ParseU32Field(blk, "dimGetDimIdVidx", g_Off.dimGetDimIdVidx);
    ParseU32Field(blk, "levelGetSeed32Vidx", g_Off.levelGetSeed32Vidx);
    ParseU32Field(blk, "levelGetSeed64Vidx", g_Off.levelGetSeed64Vidx);
    ParseU32Field(blk, "levelGetLevelDataVidx", g_Off.levelGetLevelDataVidx);
    ParseU32Field(blk, "levelDataLevelName", g_Off.levelDataLevelName);
    ParseU32Field(blk, "levelDataFlatOptions", g_Off.levelDataFlatOptions);
    ParseU32Field(blk, "levelDataFastGenVal", g_Off.levelDataFastGenVal);
    ParseU32Field(blk, "levelDataFastGenFlag", g_Off.levelDataFastGenFlag);
    ParseU32Field(blk, "owGenPrelimSubobjOffset", g_Off.owGenPrelimSubobjOffset);
    ParseU32Field(blk, "owGenPrelimSurfVidx", g_Off.owGenPrelimSurfVidx);
    ParseU32Field(blk, "owGenGetBiomeSourceVidx", g_Off.owGenGetBiomeSourceVidx);
    ParseU32Field(blk, "biomeSourceGetBiomeVidx", g_Off.biomeSourceGetBiomeVidx);
    ParseU32Field(blk, "biomeIdOffset", g_Off.biomeIdOffset);
    ParseU32Field(blk, "biomeNameOffset", g_Off.biomeNameOffset);

    g_Off.verified = (g_Off.rvaOwGenCtor != 0u && g_Off.rvaOwGenDtor != 0u && g_Off.rvaOwGenPrelimSurf != 0u);
    LogFmt("INFO", "[HostOffsets] PE=%s verified=%d (owGenCtor=0x%llX owGenDtor=0x%llX prelimSurf=0x%llX) from %ls",
           g_Off.peKey.c_str(), g_Off.verified ? 1 : 0,
           static_cast<unsigned long long>(g_Off.rvaOwGenCtor),
           static_cast<unsigned long long>(g_Off.rvaOwGenDtor),
           static_cast<unsigned long long>(g_Off.rvaOwGenPrelimSurf),
           usedPath.c_str());
    return g_Off.verified;
}

bool TryReadStdStringSafe(const void* stdStrPtr, char* outBuf, size_t outCap) noexcept {
    if (outBuf == nullptr || outCap == 0u) return false;
    outBuf[0] = '\0';
    if (!IsReadableUserMemory(stdStrPtr, 32u)) return false;
    __try {
        ++g_HostSehProbeDepth;
        const auto* base = static_cast<const uint8_t*>(stdStrPtr);
        const size_t sz  = *reinterpret_cast<const size_t*>(base + 16u);
        const size_t res = *reinterpret_cast<const size_t*>(base + 24u);
        bool ok = false;
        if (sz > 0u && sz < 4096u && res >= sz && res < 65536u) {
            const char* chars = (res >= 16u)
                ? *reinterpret_cast<const char* const*>(base)
                : reinterpret_cast<const char*>(base);
            if (IsReadableUserMemory(chars, sz)) {
                const size_t copyN = std::min(sz, outCap - 1u);
                std::memcpy(outBuf, chars, copyN);
                outBuf[copyN] = '\0';
                ok = true;
            }
        }
        --g_HostSehProbeDepth;
        return ok;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
        outBuf[0] = '\0';
        return false;
    }
}

// Verified ABI: OverworldGeneratorMultinoise::vtbl[49] -> const BiomeSource*
const void* TryQueryBiomeSourceSafe(const void* owGen) noexcept {
    if (!IsReadableUserMemory(owGen, 0xD50u, 7u)) return nullptr;
    __try {
        ++g_HostSehProbeDepth;
        void* const* vtbl = *reinterpret_cast<void* const* const*>(owGen);
        const void* bs = nullptr;
        if (IsReadableUserMemory(vtbl, (g_Off.owGenGetBiomeSourceVidx + 1u) * 8u, 7u)) {
            using FnGetBS = const void* (__fastcall*)(const void*);
            auto fn = reinterpret_cast<FnGetBS>(vtbl[g_Off.owGenGetBiomeSourceVidx]);
            if (fn != nullptr) {
                bs = fn(owGen);
                if (!IsReadableUserMemory(bs, 16u, 7u)) bs = nullptr;
            }
        }
        --g_HostSehProbeDepth;
        return bs;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
        return nullptr;
    }
}

void* __fastcall DetourOwGenCtor(void* self, void* dim, uint64_t seed, void* biomeReg) {
    void* ret = g_OrigOwGenCtor(self, dim, seed, biomeReg);
    if (ret != nullptr && !IsProcessTerminating()) {
        const void* bs = TryQueryBiomeSourceSafe(ret);
        void* lvl = nullptr;
        if (IsReadableUserMemory(dim, g_Off.dimLevel + 8u)) {
            __try {
                ++g_HostSehProbeDepth;
                lvl = *reinterpret_cast<void* const*>(static_cast<const uint8_t*>(dim) + g_Off.dimLevel);
                --g_HostSehProbeDepth;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                --g_HostSehProbeDepth;
                lvl = nullptr;
            }
        }
        ::AcquireSRWLockExclusive(&g_GenLock);
        g_OwGenPtr       = ret;
        g_OwBiomeSrcPtr  = bs;
        g_ServerLevelPtr = lvl;
        ::ReleaseSRWLockExclusive(&g_GenLock);
        g_WorldEpoch.fetch_add(1ull, std::memory_order_acq_rel);
        LogFmt("INFO", "[HostWorldGen] Captured OverworldGeneratorMultinoise=%p dim=%p level=%p biomeSrc=%p seed=%lld",
               ret, dim, lvl, bs, static_cast<long long>(seed));
    }
    return ret;
}

void* __fastcall DetourOwGenDtor(void* self, uint32_t flags) {
    bool cleared = false;
    ::AcquireSRWLockExclusive(&g_GenLock);
    if (g_OwGenPtr == self) {
        g_OwGenPtr       = nullptr;
        g_OwBiomeSrcPtr  = nullptr;
        g_ServerLevelPtr = nullptr;
        cleared = true;
    }
    ::ReleaseSRWLockExclusive(&g_GenLock);
    if (cleared) {
        g_WorldEpoch.fetch_add(1ull, std::memory_order_acq_rel);
        LogFmt("INFO", "[HostWorldGen] Released OverworldGeneratorMultinoise=%p (epoch=%llu)",
               self, static_cast<unsigned long long>(g_WorldEpoch.load(std::memory_order_relaxed)));
    }
    return g_OrigOwGenDtor(self, flags);
}

// Verified ABI: ILevel::vtbl[136] getLevelSeed64(out*), ILevel::vtbl[174] getLevelData(), LevelData fields
bool TryExtractLevelMetadataSafe(void* levelPtr, int32_t dimId, BedrockHostWorldMetaV1& out) noexcept {
    if (!IsReadableUserMemory(levelPtr, 16u, 7u)) return false;
    __try {
        ++g_HostSehProbeDepth;
        void* const* lvlVtbl = *reinterpret_cast<void* const* const*>(levelPtr);
        if (!IsReadableUserMemory(lvlVtbl, (g_Off.levelGetLevelDataVidx + 1u) * 8u, 7u)) {
            --g_HostSehProbeDepth;
            return false;
        }

        // 1. 64-bit LevelSeed64 via verified ILevel::vtbl[136] (+0x440)
        using FnGetSeed64 = uint64_t* (__fastcall*)(const void*, uint64_t*);
        if (auto fnSeed = reinterpret_cast<FnGetSeed64>(lvlVtbl[g_Off.levelGetSeed64Vidx]); fnSeed != nullptr) {
            uint64_t seedOut = 0ull;
            fnSeed(levelPtr, &seedOut);
            out.randomSeed = static_cast<int64_t>(seedOut);
        }

        // 2. LevelData* via verified ILevel::vtbl[174] (+0x570)
        using FnGetLevelData = void* (__fastcall*)(void*);
        void* ld = nullptr;
        if (auto fnLd = reinterpret_cast<FnGetLevelData>(lvlVtbl[g_Off.levelGetLevelDataVidx]); fnLd != nullptr) {
            ld = fnLd(levelPtr);
        }

        if (IsReadableUserMemory(ld, g_Off.levelDataFastGenFlag + 4u)) {
            const auto* ldBytes = static_cast<const uint8_t*>(ld);
            TryReadStdStringSafe(ldBytes + g_Off.levelDataLevelName, out.levelName, sizeof(out.levelName));

            // GeneratorType: fast cache at +0x634/+0x630, fallback to LevelData::_getValue(sGeneratorKey)
            if (ldBytes[g_Off.levelDataFastGenFlag] == 1u) {
                out.generatorType = *reinterpret_cast<const int32_t*>(ldBytes + g_Off.levelDataFastGenVal);
            } else if (g_Off.rvaLevelDataGetValue != 0u && g_Off.rvaGenKey != 0u) {
                using FnGetValue = const uint8_t* (__fastcall*)(const void*, const void*);
                auto fnGetVal = reinterpret_cast<FnGetValue>(g_Off.moduleBase + g_Off.rvaLevelDataGetValue);
                const void* genKey = reinterpret_cast<const void*>(g_Off.moduleBase + g_Off.rvaGenKey);
                const uint8_t* val = fnGetVal(ld, genKey);
                if (IsReadableUserMemory(val, 0x24u) && val[0x20] == 4u) {
                    out.generatorType = *reinterpret_cast<const int32_t*>(val);
                }
            }

            // SpawnPos: LevelData::_getValue(sSpawnPosKey), type tag 6 at +0x20 -> int32_t[3]
            if (g_Off.rvaLevelDataGetValue != 0u && g_Off.rvaSpawnKey != 0u) {
                using FnGetValue = const uint8_t* (__fastcall*)(const void*, const void*);
                auto fnGetVal = reinterpret_cast<FnGetValue>(g_Off.moduleBase + g_Off.rvaLevelDataGetValue);
                const void* spKey = reinterpret_cast<const void*>(g_Off.moduleBase + g_Off.rvaSpawnKey);
                const uint8_t* val = fnGetVal(ld, spKey);
                if (IsReadableUserMemory(val, 0x24u) && val[0x20] == 6u) {
                    out.spawnX = *reinterpret_cast<const int32_t*>(val + 0u);
                    out.spawnY = *reinterpret_cast<const int32_t*>(val + 4u);
                    out.spawnZ = *reinterpret_cast<const int32_t*>(val + 8u);
                }
            }
        }
        out.dimensionId = dimId;
        --g_HostSehProbeDepth;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
        return false;
    }
}

void ClassifyBiomeSurface(
    std::string_view biomeName,
    int16_t          surfY,
    int16_t          seaLevel,
    uint8_t&         outClass,
    uint32_t&        outRgb24
) noexcept {
    auto has = [&](std::string_view sub) noexcept {
        return biomeName.find(sub) != std::string_view::npos;
    };

    if (surfY < seaLevel) {
        if (has("frozen")) {
            outClass = BEDROCK_SURFACE_ICE;
            outRgb24 = 0x9AD0F5u;
            return;
        }
        outClass = BEDROCK_SURFACE_WATER;
        if (has("warm_ocean"))          outRgb24 = 0x2898C4u;
        else if (has("lukewarm_ocean")) outRgb24 = 0x2A80B8u;
        else if (has("cold_ocean"))     outRgb24 = 0x224688u;
        else if (has("swamp") || has("mangrove")) outRgb24 = 0x4A6B52u;
        else                            outRgb24 = 0x2B5EA8u;
        return;
    }

    if (has("desert") || has("beach")) {
        if (has("snowy_beach")) {
            outClass = BEDROCK_SURFACE_SNOW;
            outRgb24 = 0xEEF4F8u;
        } else {
            outClass = BEDROCK_SURFACE_SAND;
            outRgb24 = 0xDBD3A0u;
        }
        return;
    }
    if (has("badlands") || has("mesa")) {
        if (surfY > 86) {
            outClass = BEDROCK_SURFACE_TERRACOTTA;
            outRgb24 = 0x9E5238u;
        } else {
            outClass = BEDROCK_SURFACE_RED_SAND;
            outRgb24 = 0xBE662Au;
        }
        return;
    }
    if (has("snow") || has("frozen") || has("ice") || has("jagged_peaks") || has("grove") ||
        (surfY >= 145 && (has("peaks") || has("slopes") || has("mountain")))) {
        outClass = has("ice_spikes") ? BEDROCK_SURFACE_ICE : BEDROCK_SURFACE_SNOW;
        outRgb24 = has("ice_spikes") ? 0xA4D6F6u : 0xEFF5F9u;
        return;
    }
    if (has("stony") || has("windswept_gravelly") || (surfY >= 122 && has("windswept"))) {
        outClass = BEDROCK_SURFACE_STONE;
        outRgb24 = 0x7D7E80u;
        return;
    }
    if (has("mushroom")) {
        outClass = BEDROCK_SURFACE_MYCELIUM;
        outRgb24 = 0x6F6265u;
        return;
    }
    if (has("mangrove")) {
        outClass = BEDROCK_SURFACE_MUD;
        outRgb24 = 0x4E6A36u;
        return;
    }
    if (has("mega_taiga") || has("redwood") || has("old_growth_pine") || has("old_growth_spruce")) {
        outClass = BEDROCK_SURFACE_PODZOL;
        outRgb24 = 0x685838u;
        return;
    }

    // Grass biomes with accurate Minecraft biome grass colors
    outClass = BEDROCK_SURFACE_GRASS;
    if (has("savanna"))                                outRgb24 = 0xA8A452u;
    else if (has("jungle") || has("bamboo"))           outRgb24 = 0x4EAD35u;
    else if (has("swamp"))                             outRgb24 = 0x56683Au;
    else if (has("taiga") || has("spruce"))            outRgb24 = 0x668D60u;
    else if (has("birch"))                             outRgb24 = 0x76A454u;
    else if (has("dark_forest") || has("roofed"))      outRgb24 = 0x487638u;
    else if (has("cherry"))                            outRgb24 = 0x98B85Cu;
    else if (has("pale_garden"))                       outRgb24 = 0x72786Au;
    else if (has("meadow"))                            outRgb24 = 0x6AA65Au;
    else if (has("forest"))                            outRgb24 = 0x68A248u;
    else                                               outRgb24 = 0x79AE4Eu; // plains / riverbanks
}

// Verified ABI: OverworldGeneratorMultinoise::getPreliminarySurfaceLevel(owGen + 0x70, &opt, packedDivPos4)
// + MultinoiseBiomeSource::getBiome(biomeSrc, &opts)
struct StdOptionalShort {
    int16_t value;
    uint8_t hasValue;
    uint8_t pad;
};
static_assert(sizeof(StdOptionalShort) == 4u, "StdOptionalShort must match MSVC std::optional<short>");

struct GetBiomeOptionsRaw {
    int32_t  x;
    int32_t  y;
    int32_t  z;
    uint32_t pad[5];
};

bool SampleOverworldPointSafe(
    const void*  owGen,
    const void*  biomeSrc,
    int32_t      wx,
    int32_t      wz,
    BedrockHostTerrainSampleV1& outSample
) noexcept {
    outSample = {};
    if (owGen == nullptr) return false;
    __try {
        ++g_HostSehProbeDepth;
        // CRITICAL VERIFIED MULTIPLE-INHERITANCE ADJUSTMENT:
        // IPreliminarySurfaceProvider sub-object is at owGen + 0x70 (112 bytes)!
        const uint8_t* prelimSubobj = static_cast<const uint8_t*>(owGen) + g_Off.owGenPrelimSubobjOffset;
        void* const* secVtbl = *reinterpret_cast<void* const* const*>(prelimSubobj);
        using FnPrelimSurf = StdOptionalShort* (__fastcall*)(const void*, StdOptionalShort*, uint64_t);
        auto fnSurf = reinterpret_cast<FnPrelimSurf>(secVtbl[g_Off.owGenPrelimSurfVidx]);

        const int32_t qx = wx >> 2;
        const int32_t qz = wz >> 2;
        const uint64_t packedDiv4 =
            (static_cast<uint64_t>(static_cast<uint32_t>(qz)) << 32u) |
            static_cast<uint64_t>(static_cast<uint32_t>(qx));

        StdOptionalShort opt{};
        fnSurf(prelimSubobj, &opt, packedDiv4);
        if (opt.hasValue == 0u || opt.value == 0x7FFF || opt.value < -64 || opt.value > 384) {
            --g_HostSehProbeDepth;
            return false;
        }

        const int16_t surfY = opt.value;
        const int16_t seaY  = 63;
        uint16_t biomeId = 1u;
        char biomeNameBuf[96]{};

        if (biomeSrc != nullptr) {
            void* const* bsVtbl = *reinterpret_cast<void* const* const*>(biomeSrc);
            using FnGetBiome = const void* (__fastcall*)(const void*, const GetBiomeOptionsRaw*);
            auto fnBiome = reinterpret_cast<FnGetBiome>(bsVtbl[g_Off.biomeSourceGetBiomeVidx]);
            if (fnBiome != nullptr) {
                GetBiomeOptionsRaw opts{};
                opts.x = wx;
                opts.y = std::max<int32_t>(surfY, seaY);
                opts.z = wz;
                const void* biome = fnBiome(biomeSrc, &opts);
                if (IsReadableUserMemory(biome, g_Off.biomeNameOffset + 32u)) {
                    const auto* bb = static_cast<const uint8_t*>(biome);
                    biomeId = *reinterpret_cast<const uint16_t*>(bb + g_Off.biomeIdOffset);
                    TryReadStdStringSafe(bb + g_Off.biomeNameOffset, biomeNameBuf, sizeof(biomeNameBuf));
                }
            }
        }

        uint8_t surfClass = BEDROCK_SURFACE_GRASS;
        uint32_t rgb24    = 0x79AE4Eu;
        ClassifyBiomeSurface(biomeNameBuf, surfY, seaY, surfClass, rgb24);

        outSample.surfaceY     = surfY;
        outSample.seaLevel     = seaY;
        outSample.biomeId      = biomeId;
        outSample.surfaceClass = surfClass;
        outSample.flags        = BEDROCK_SAMPLE_FLAG_VALID | BEDROCK_SAMPLE_FLAG_BIOME_RGB |
                                 ((surfY < seaY) ? BEDROCK_SAMPLE_FLAG_UNDERWATER : 0u);
        outSample.rgb24        = rgb24;
        --g_HostSehProbeDepth;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
        return false;
    }
}

void ParseFlatSurfaceSummary(const char* flatJson, int16_t& outSurfY, uint8_t& outClass, uint32_t& outRgb) noexcept {
    // Classic Bedrock superflat defaults: Y=-64 bedrock(1), dirt(2), grass(1) -> surface top Y=-60
    outSurfY = -60;
    outClass = BEDROCK_SURFACE_GRASS;
    outRgb   = 0x79AE4Eu;
    if (flatJson == nullptr || flatJson[0] == '\0') return;

    std::string_view sv(flatJson);
    int32_t yTop = -64;
    std::string lastBlock;
    size_t pos = 0u;
    while ((pos = sv.find("\"block_name\"", pos)) != std::string_view::npos) {
        size_t q0 = sv.find('\"', pos + 12u);
        if (q0 == std::string_view::npos) break;
        size_t q1 = sv.find('\"', q0 + 1u);
        if (q1 == std::string_view::npos) break;
        std::string_view bname = sv.substr(q0 + 1u, q1 - q0 - 1u);
        size_t cPos = sv.find("\"count\"", q1);
        int32_t cnt = 1;
        if (cPos != std::string_view::npos && cPos < q1 + 64u) {
            size_t col = sv.find(':', cPos + 7u);
            if (col != std::string_view::npos) {
                cnt = std::max(1, std::atoi(flatJson + col + 1u));
            }
        }
        if (bname.find("air") == std::string_view::npos) {
            yTop += cnt;
            lastBlock.assign(bname.data(), bname.size());
        } else {
            yTop += cnt;
        }
        pos = q1 + 1u;
    }
    if (!lastBlock.empty()) {
        outSurfY = static_cast<int16_t>(std::clamp(yTop, -64, 319));
        if (lastBlock.find("sand") != std::string::npos) { outClass = BEDROCK_SURFACE_SAND; outRgb = 0xDBD3A0u; }
        else if (lastBlock.find("snow") != std::string::npos) { outClass = BEDROCK_SURFACE_SNOW; outRgb = 0xEFF5F9u; }
        else if (lastBlock.find("stone") != std::string::npos) { outClass = BEDROCK_SURFACE_STONE; outRgb = 0x7D7E80u; }
        else if (lastBlock.find("water") != std::string::npos) { outClass = BEDROCK_SURFACE_WATER; outRgb = 0x2B5EA8u; }
        else if (lastBlock.find("terracotta") != std::string::npos) { outClass = BEDROCK_SURFACE_TERRACOTTA; outRgb = 0x9E5238u; }
        else { outClass = BEDROCK_SURFACE_GRASS; outRgb = 0x79AE4Eu; }
    }
}

// ============================================================================
// BedrockHostApiV1 C-ABI Exports
// ============================================================================

uint32_t Api_IsWorldActive(void) {
    return g_WorldActive.load(std::memory_order_acquire) ? 1u : 0u;
}

uint64_t Api_GetWorldEpoch(void) {
    return g_WorldEpoch.load(std::memory_order_acquire);
}

int32_t Api_GetWorldMetadata(BedrockHostWorldMetaV1* outMeta) {
    if (outMeta == nullptr || outMeta->structSize < sizeof(BedrockHostWorldMetaV1)) return 0;
    BedrockHostWorldMetaV1 meta{};
    meta.structSize    = sizeof(BedrockHostWorldMetaV1);
    meta.abiVersion    = BEDROCK_HOST_API_ABI_V1;
    meta.generatorType = -1;
    meta.dimensionId   = g_ActiveDimId.load(std::memory_order_acquire);

    void* lvl = nullptr;
    bool  hasOwGen = false;
    ::AcquireSRWLockShared(&g_GenLock);
    hasOwGen = (g_OwGenPtr != nullptr);
    lvl = (g_ServerLevelPtr != nullptr) ? g_ServerLevelPtr : g_ClientLevelPtr;
    ::ReleaseSRWLockShared(&g_GenLock);

    if (lvl == nullptr) {
        std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
        if (g_HasCachedMeta) {
            *outMeta = g_CachedMeta;
            return 1;
        }
        *outMeta = meta;
        return 0;
    }

    if (!TryExtractLevelMetadataSafe(lvl, meta.dimensionId, meta)) {
        *outMeta = meta;
        return 0;
    }
    meta.isLocalServer = hasOwGen ? 1u : 0u;
    if (hasOwGen && (meta.generatorType == 1 || meta.generatorType < 0)) {
        meta.hasGeneratorSampler |= BEDROCK_HOST_SAMPLER_OVERWORLD;
    }
    if (meta.generatorType == 2) {
        meta.hasGeneratorSampler |= BEDROCK_HOST_SAMPLER_FLAT;
    }

    {
        std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
        g_CachedMeta    = meta;
        g_HasCachedMeta = true;
    }
    *outMeta = meta;
    return 1;
}

int32_t Api_SampleTerrainGrid(
    int32_t                     dimId,
    int32_t                     originBlockX,
    int32_t                     originBlockZ,
    uint32_t                    stepBlocks,
    uint32_t                    gridDim,
    BedrockHostTerrainSampleV1* outSamples
) {
    if (outSamples == nullptr || gridDim == 0u || gridDim > 128u || stepBlocks == 0u) return 0;
    if (dimId != 0) return 0; // Only Overworld & Flat verified in 1.26.7101.0

    BedrockHostWorldMetaV1 meta{};
    meta.structSize = sizeof(meta);
    const bool haveMeta = (Api_GetWorldMetadata(&meta) != 0);

    // 1. Flat world exact analytic path
    if (haveMeta && meta.generatorType == 2) {
        int16_t flatY = -60;
        uint8_t flatCls = BEDROCK_SURFACE_GRASS;
        uint32_t flatRgb = 0x79AE4Eu;
        ParseFlatSurfaceSummary(meta.flatLayersJson, flatY, flatCls, flatRgb);
        const size_t n = static_cast<size_t>(gridDim) * static_cast<size_t>(gridDim);
        for (size_t i = 0u; i < n; ++i) {
            outSamples[i].surfaceY     = flatY;
            outSamples[i].seaLevel     = -64;
            outSamples[i].biomeId      = 1u;
            outSamples[i].surfaceClass = flatCls;
            outSamples[i].flags        = BEDROCK_SAMPLE_FLAG_VALID | BEDROCK_SAMPLE_FLAG_FLAT | BEDROCK_SAMPLE_FLAG_BIOME_RGB;
            outSamples[i].rgb24        = flatRgb;
        }
        return 1;
    }

    // 2. Real Mojang OverworldGeneratorMultinoise + MultinoiseBiomeSource path under shared SRWLOCK!
    ::AcquireSRWLockShared(&g_GenLock);
    const void* owGen = g_OwGenPtr;
    const void* biomeSrc = g_OwBiomeSrcPtr;
    if (owGen == nullptr || !g_Off.verified) {
        ::ReleaseSRWLockShared(&g_GenLock);
        return 0;
    }

    uint32_t validCount = 0u;
    const int32_t halfStep = static_cast<int32_t>(stepBlocks / 2u);
    for (uint32_t gz = 0u; gz < gridDim; ++gz) {
        const int32_t wz = originBlockZ + static_cast<int32_t>(gz * stepBlocks) + halfStep;
        for (uint32_t gx = 0u; gx < gridDim; ++gx) {
            const int32_t wx = originBlockX + static_cast<int32_t>(gx * stepBlocks) + halfStep;
            BedrockHostTerrainSampleV1& dst = outSamples[gz * gridDim + gx];
            if (SampleOverworldPointSafe(owGen, biomeSrc, wx, wz, dst)) {
                ++validCount;
            }
        }
    }
    ::ReleaseSRWLockShared(&g_GenLock);
    return (validCount > 0u) ? 1 : 0;
}

void Api_NotifyActiveDimension(void* dimPtr, void* levelPtr, int32_t dimId) {
    bool changed = false;
    ::AcquireSRWLockExclusive(&g_GenLock);
    if (g_ClientDimPtr != dimPtr || g_ClientLevelPtr != levelPtr) {
        g_ClientDimPtr   = dimPtr;
        g_ClientLevelPtr = levelPtr;
        changed = true;
    }
    ::ReleaseSRWLockExclusive(&g_GenLock);

    const int32_t prevDim = g_ActiveDimId.exchange(dimId, std::memory_order_acq_rel);
    const bool wasActive  = g_WorldActive.exchange(true, std::memory_order_acq_rel);
    if (changed || !wasActive || (prevDim != -1 && prevDim != dimId)) {
        g_WorldEpoch.fetch_add(1ull, std::memory_order_acq_rel);
        {
            std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
            g_HasCachedMeta = false;
        }
        BedrockHostWorldMetaV1 meta{};
        meta.structSize = sizeof(meta);
        if (Api_GetWorldMetadata(&meta) != 0) {
            LogFmt("INFO", "[HostWorld] Active world=\"%s\" seed=%lld gen=%d dim=%d samplerMask=0x%X localSrv=%u",
                   meta.levelName, static_cast<long long>(meta.randomSeed), meta.generatorType,
                   meta.dimensionId, meta.hasGeneratorSampler, meta.isLocalServer);
        }
    }
}

void Api_NotifyWorldReset(int32_t newDimId) {
    ::AcquireSRWLockExclusive(&g_GenLock);
    g_ClientDimPtr   = nullptr;
    g_ClientLevelPtr = nullptr;
    ::ReleaseSRWLockExclusive(&g_GenLock);
    g_ActiveDimId.store(newDimId, std::memory_order_release);
    if (newDimId < 0) {
        g_WorldActive.store(false, std::memory_order_release);
    }
    {
        std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
        g_HasCachedMeta = false;
    }
    g_WorldEpoch.fetch_add(1ull, std::memory_order_acq_rel);
}

static const BedrockHostApiV1 g_HostApiTable = {
    sizeof(BedrockHostApiV1),
    BEDROCK_HOST_API_ABI_V1,
    &Api_IsWorldActive,
    &Api_GetWorldEpoch,
    &Api_GetWorldMetadata,
    &Api_SampleTerrainGrid,
    &Api_NotifyActiveDimension,
    &Api_NotifyWorldReset
};

DWORD WINAPI HostInitThread(LPVOID) {
    if (g_Initialized.exchange(true, std::memory_order_acq_rel)) return 0u;
    InitDirectories();
    g_VehHandle = ::AddVectoredExceptionHandler(1u, HostVehHandler);
    LogFmt("INFO", "=== BedrockInjector.dll Host Runtime v1.1 starting (PID=%lu) ===", ::GetCurrentProcessId());

    if (LoadHostOffsets() && g_Off.verified) {
        MH_Initialize();
        void* ctorTarget = reinterpret_cast<void*>(g_Off.moduleBase + g_Off.rvaOwGenCtor);
        void* dtorTarget = reinterpret_cast<void*>(g_Off.moduleBase + g_Off.rvaOwGenDtor);
        if (MH_CreateHook(ctorTarget, reinterpret_cast<void*>(&DetourOwGenCtor), reinterpret_cast<void**>(&g_OrigOwGenCtor)) == MH_OK &&
            MH_EnableHook(ctorTarget) == MH_OK) {
            LogFmt("INFO", "[HostHooks] Hooked OverworldGeneratorMultinoise::ctor @ 0x%llX",
                   static_cast<unsigned long long>(g_Off.rvaOwGenCtor));
        } else {
            LogFmt("WARN", "[HostHooks] Failed to hook OverworldGeneratorMultinoise::ctor");
        }
        if (MH_CreateHook(dtorTarget, reinterpret_cast<void*>(&DetourOwGenDtor), reinterpret_cast<void**>(&g_OrigOwGenDtor)) == MH_OK &&
            MH_EnableHook(dtorTarget) == MH_OK) {
            LogFmt("INFO", "[HostHooks] Hooked OverworldGeneratorMultinoise::dtor @ 0x%llX",
                   static_cast<unsigned long long>(g_Off.rvaOwGenDtor));
        } else {
            LogFmt("WARN", "[HostHooks] Failed to hook OverworldGeneratorMultinoise::dtor");
        }
    }
    LogFmt("INFO", "=== BedrockInjector.dll Host Runtime ready (BedrockHostApiV1 exported) ===");
    return 0u;
}

} // namespace
} // namespace bedrockinjector::host

extern "C" __declspec(dllexport) const BedrockHostApiV1* BedrockInjector_QueryHostApiV1(uint32_t abiVersion) {
    if (abiVersion != BEDROCK_HOST_API_ABI_V1) return nullptr;
    return &bedrockinjector::host::g_HostApiTable;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        bedrockinjector::host::g_SelfModule = hinst;
        ::DisableThreadLibraryCalls(hinst);
        HANDLE th = ::CreateThread(nullptr, 0u, bedrockinjector::host::HostInitThread, nullptr, 0u, nullptr);
        if (th != nullptr) ::CloseHandle(th);
    } else if (reason == DLL_PROCESS_DETACH) {
        if (reserved == nullptr && !bedrockinjector::host::IsProcessTerminating()) {
            if (bedrockinjector::host::g_VehHandle != nullptr) {
                ::RemoveVectoredExceptionHandler(bedrockinjector::host::g_VehHandle);
                bedrockinjector::host::g_VehHandle = nullptr;
            }
        }
    }
    return TRUE;
}
