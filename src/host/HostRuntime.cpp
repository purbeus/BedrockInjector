// BedrockInjector.dll — Priority-5 Shared In-Process Host Runtime (BedrockHostApiV1)
// Provides:
//   - Unified runtime logging (BedrockRuntime\logs\bedrockinjector.log) & shared VEH/SEH coordination
//   - Verified retail Bedrock 1.26.7101.0 (6B1C57C1_149EE000) LevelData metadata (extracted synchronously
//     on owner threads only — zero worker-thread ILevel* dereferences!)
//   - 1:1 Mojang OverworldGeneratorMultinoise + MultinoiseBiomeSource quart-deduplicated terrain/biome sampling
//   - Zero MinHook collisions against VibrantPT.dll (priority 10) and BedrockLOD.dll (priority 20)

#include "host/BedrockHostApiV1.h"
#include "host/BedrockHostApiV3.h"
#include "host/BlockVisualRegistry.h"
#include "host/HostStageSuppressor.h"

#include <MinHook.h>
#include <Windows.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cmath>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace bedrockinjector::host {
namespace {

struct HostOffsets {
    bool        verified = false;
    uintptr_t   moduleBase = 0u;
    std::string peKey;

    uintptr_t rvaOwGenCtor = 0u;
    uintptr_t rvaOwGenDtor = 0u;
    uintptr_t rvaOwGenPrelimSurf = 0u;
    uintptr_t rvaOw2dGenCtor = 0u;
    uintptr_t rvaOw2dGenDtor = 0u;
    uintptr_t rvaNetherGenCtor = 0u;
    uintptr_t rvaNetherGenDtor = 0u;
    uintptr_t rvaEndGenCtor = 0u;
    uintptr_t rvaEndGenDtor = 0u;
    uintptr_t rvaEndGenGetHeights = 0u;
    uintptr_t rvaFlatGenCtor = 0u;
    uintptr_t rvaFlatGenDtor = 0u;
    uintptr_t rvaSampleTargetPoint = 0u;
    uintptr_t rvaRTreeSearch = 0u;
    uintptr_t rvaLevelDataGetValue = 0u;
    uintptr_t rvaGenKey = 0u;
    uintptr_t rvaSpawnKey = 0u;
    uintptr_t rvaAirBlockTypeGlobal = 0u;

    uint32_t dimLevel = 192u;
    uint32_t dimChunkSource = 472u;
    uint32_t dimWorldGenerator = 480u;
    uint32_t dimGetDimIdVidx = 3u;
    uint32_t csGetExistingChunkVidx = 3u;
    uint32_t lcMin = 96u;
    uint32_t lcMax = 108u;
    uint32_t lcSubChunks = 552u;
    uint32_t lcSubChunkSize = 104u;
    uint32_t scBlocksReadPtr = 48u;
    uint32_t levelGetSeed32Vidx = 135u;
    uint32_t levelGetSeed64Vidx = 136u;
    uint32_t levelGetLevelDataVidx = 174u;
    uint32_t levelDataLevelName = 688u;
    uint32_t levelDataFlatOptions = 976u;
    uint32_t levelDataFastGenVal = 1584u;
    uint32_t levelDataFastGenFlag = 1588u;
    uint32_t wgPrepareHeightsVidx = 46u;
    uint32_t wgGetBiomeSourceVidx = 49u;
    uint32_t owGenPrelimSubobjOffset = 112u;
    uint32_t owGenPrelimSurfVidx = 1u;
    uint32_t owGenGetBiomeSourceVidx = 49u;
    uint32_t netherGenBiomeSrcOffset = 592u;
    uint32_t endGenBiomeSrcOffset = 568u;
    uint32_t flatGenPrototypeBlocksOffset = 384u;
    uint32_t flatGenPrototypeHeightOffset = 404u;
    uint32_t flatGenBiomeSrcOffset = 440u;
    uint32_t biomeSourceGetBiomeVidx = 12u;
    uint32_t biomeSrcClimatePtr = 8u;
    uint32_t biomeSrcRTreeRoot = 40u;
    uint32_t biomeSrcRTreeIsLeaf = 184u;
    uint32_t biomeSrcRTreeValid = 200u;
    uint32_t rtreeNodeBiomePtr = 136u;
    uint32_t biomeIdOffset = 360u;
    uint32_t biomeNameOffset = 408u;
    uint32_t blockTypeOffset = 104u;
    uint32_t blockTypeNameInfoOffset = 152u;
    uint32_t blockNameStrOffset = 88u;
};

HMODULE               g_SelfModule = nullptr;
std::filesystem::path g_DllDir;
std::filesystem::path g_LogsDir;
wchar_t               g_LogPathW[MAX_PATH]{ L"bedrockinjector.log" };
wchar_t               g_CrashPathW[MAX_PATH]{ L"bedrockinjector_crash.log" };
std::mutex            g_LogMutex;
HANDLE                g_LogHandle = INVALID_HANDLE_VALUE;
PVOID                 g_VehHandle = nullptr;
std::atomic<uint32_t> g_CrashEntries{ 0u };
HostOffsets           g_Off{};

struct CachedModRange {
    uintptr_t base = 0u;
    uintptr_t end  = 0u;
    char      name[32]{};
};
CachedModRange        g_VehModRanges[8]{};
std::atomic<uint32_t> g_VehModRangeCount{ 0u };

thread_local int g_HostSehProbeDepth = 0;

SRWLOCK               g_GenLock = SRWLOCK_INIT;
void*                 g_OwGenPtr = nullptr;
const void*           g_OwBiomeSrcPtr = nullptr;
bool                  g_OwIsMultinoise = true;
void*                 g_NetherGenPtr = nullptr;
const void*           g_NetherBiomeSrcPtr = nullptr;
void*                 g_EndGenPtr = nullptr;
void*                 g_FlatGenPtr = nullptr;
std::atomic<uint64_t> g_LoggedSampleEpoch{ 0ull };
std::atomic<uint64_t> g_LoggedSampleV2Epoch[3]{ 0ull, 0ull, 0ull };

std::atomic<int32_t>  g_ActiveDimId{ -1 };
std::atomic<bool>     g_WorldActive{ false };
std::atomic<uint64_t> g_WorldEpoch{ 1ull };
std::atomic<bool>     g_Initialized{ false };

// Authoritative live client Dimension::mChunkSource pointer (captured synchronously in NotifyActiveDimension, cleared on WorldReset)
SRWLOCK               g_ChunkSrcLock = SRWLOCK_INIT;
void*                 g_ActiveDimChunkSource = nullptr;
int32_t               g_ActiveChunkSrcDimId  = -1;
std::atomic<uint64_t> g_LoggedChunkSrcEpoch{ 0ull };

// Pure POD cached world metadata (ONLY written synchronously on server/main threads while ILevel* is live!)
std::mutex             g_MetaCacheMutex;
BedrockHostWorldMetaV1 g_CachedMeta{};
bool                   g_HasCachedMeta = false;

using FnGenCtor = void* (__fastcall*)(void* self, void* dim, uint64_t seed, void* arg4);
using FnGenDtor = void* (__fastcall*)(void* self, uint32_t flags);
FnGenCtor g_OrigOwGenCtor = nullptr;
FnGenDtor g_OrigOwGenDtor = nullptr;
FnGenCtor g_OrigOw2dGenCtor = nullptr;
FnGenDtor g_OrigOw2dGenDtor = nullptr;
FnGenCtor g_OrigNetherGenCtor = nullptr;
FnGenDtor g_OrigNetherGenDtor = nullptr;
FnGenCtor g_OrigEndGenCtor = nullptr;
FnGenDtor g_OrigEndGenDtor = nullptr;
FnGenCtor g_OrigFlatGenCtor = nullptr;
FnGenDtor g_OrigFlatGenDtor = nullptr;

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

void RegisterVehModRange(HMODULE hMod, const char* tag) noexcept {
    if (hMod == nullptr || tag == nullptr) return;
    const auto* base = reinterpret_cast<const uint8_t*>(hMod);
    const auto* dos  = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    const uintptr_t modBase = reinterpret_cast<uintptr_t>(hMod);
    const uintptr_t modEnd  = modBase + static_cast<uintptr_t>(nt->OptionalHeader.SizeOfImage);
    const uint32_t cur = g_VehModRangeCount.load(std::memory_order_acquire);
    for (uint32_t i = 0u; i < cur && i < 8u; ++i) {
        if (g_VehModRanges[i].base == modBase) return;
    }
    if (cur >= 8u) return;
    g_VehModRanges[cur].base = modBase;
    g_VehModRanges[cur].end  = modEnd;
    std::snprintf(g_VehModRanges[cur].name, sizeof(g_VehModRanges[cur].name), "%s", tag);
    g_VehModRangeCount.store(cur + 1u, std::memory_order_release);
}

void InitDirectories() noexcept {
    wchar_t buf[MAX_PATH]{};
    const DWORD n = ::GetModuleFileNameW(g_SelfModule, buf, MAX_PATH);
    g_DllDir = (n > 0u) ? std::filesystem::path(buf).parent_path() : std::filesystem::current_path();
    std::error_code ec;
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
    auto copyWidePath = [](const std::filesystem::path& p, wchar_t* dst, size_t dstCap) noexcept {
        const std::wstring w = p.wstring();
        const size_t cp = (w.size() + 1u <= dstCap) ? w.size() : (dstCap - 1u);
        std::memcpy(dst, w.data(), cp * sizeof(wchar_t));
        dst[cp] = L'\0';
    };
    copyWidePath(g_LogsDir / L"bedrockinjector.log", g_LogPathW, MAX_PATH);
    copyWidePath(g_LogsDir / L"bedrockinjector_crash.log", g_CrashPathW, MAX_PATH);
}

void WriteUnifiedLog(const char* modTag, const char* level, const char* msg) noexcept {
    if (msg == nullptr) return;
    std::lock_guard<std::mutex> lk(g_LogMutex);
    if (g_LogHandle == INVALID_HANDLE_VALUE) {
        g_LogHandle = ::CreateFileW(
            g_LogPathW, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr
        );
    }
    if (g_LogHandle == INVALID_HANDLE_VALUE) return;

    SYSTEMTIME st{};
    ::GetLocalTime(&st);
    char line[1280]{};
    const int len = std::snprintf(
        line, sizeof(line), "[%02u:%02u:%02u.%03u] [%s] [%s] %s\r\n",
        st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
        (modTag && modTag[0]) ? modTag : "HOST",
        (level && level[0]) ? level : "INFO",
        msg
    );
    if (len > 0) {
        DWORD wr = 0u;
        ::WriteFile(g_LogHandle, line, static_cast<DWORD>(std::min<int>(len, static_cast<int>(sizeof(line) - 1u))), &wr, nullptr);
    }
}

void HostLogFmt(const char* lvl, const char* fmt, ...) noexcept {
    char buf[1024]{};
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    WriteUnifiedLog("HOST", lvl, buf);
}

// Unified VEH handler across all 3 DLLs (zero loader-lock calls, zero heap allocations, capped at 32 entries)
LONG CALLBACK HostVehHandler(PEXCEPTION_POINTERS ep) noexcept {
    if (g_HostSehProbeDepth > 0) return EXCEPTION_CONTINUE_SEARCH;
    if (ep == nullptr || ep->ExceptionRecord == nullptr) return EXCEPTION_CONTINUE_SEARCH;
    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == 0xE06D7363u || code == 0x406D1388u || code == 0x80000003u) return EXCEPTION_CONTINUE_SEARCH;
    if (code != EXCEPTION_ACCESS_VIOLATION && code != EXCEPTION_ILLEGAL_INSTRUCTION &&
        code != EXCEPTION_INT_DIVIDE_BY_ZERO && code != EXCEPTION_STACK_OVERFLOW && code != 0xC0000409u) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    const uint32_t entryIdx = g_CrashEntries.fetch_add(1u, std::memory_order_relaxed);
    if (entryIdx >= 32u) return EXCEPTION_CONTINUE_SEARCH;

    // S-05: Match RIP lock-free against startup-cached module address ranges (NEVER call GetModuleHandleExA/GetModuleFileNameA in VEH!)
    const uintptr_t addr = reinterpret_cast<uintptr_t>(ep->ExceptionRecord->ExceptionAddress);
    const char* modName = "<unknown>";
    uintptr_t rva = addr;
    const uint32_t rangeCount = g_VehModRangeCount.load(std::memory_order_acquire);
    for (uint32_t i = 0u; i < rangeCount && i < 8u; ++i) {
        if (addr >= g_VehModRanges[i].base && addr < g_VehModRanges[i].end) {
            modName = g_VehModRanges[i].name;
            rva     = addr - g_VehModRanges[i].base;
            break;
        }
    }

    uintptr_t rip = 0u, rsp = 0u, rax = 0u, rcx = 0u, rdx = 0u, r8 = 0u, r9 = 0u;
    if (ep->ContextRecord != nullptr) {
        rip = ep->ContextRecord->Rip;
        rsp = ep->ContextRecord->Rsp;
        rax = ep->ContextRecord->Rax;
        rcx = ep->ContextRecord->Rcx;
        rdx = ep->ContextRecord->Rdx;
        r8  = ep->ContextRecord->R8;
        r9  = ep->ContextRecord->R9;
    }
    const ULONG_PTR info0 = (ep->ExceptionRecord->NumberParameters > 0u) ? ep->ExceptionRecord->ExceptionInformation[0] : 0u;
    const ULONG_PTR info1 = (ep->ExceptionRecord->NumberParameters > 1u) ? ep->ExceptionRecord->ExceptionInformation[1] : 0u;

    HANDLE hFile = ::CreateFileW(
        g_CrashPathW, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr
    );
    if (hFile != INVALID_HANDLE_VALUE) {
        SYSTEMTIME st{};
        ::GetLocalTime(&st);
        char buf[1024]{};
        const int len = std::snprintf(
            buf, sizeof(buf),
            "[%02u:%02u:%02u.%03u] CRASH #%u tid=%lu code=0x%08lX rip=0x%llX mod=\"%s\"+0x%llX "
            "rcx=0x%llX rdx=0x%llX r8=0x%llX r9=0x%llX rax=0x%llX rsp=0x%llX info0=0x%llX info1=0x%llX\r\n",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
            entryIdx + 1u, static_cast<unsigned long>(::GetCurrentThreadId()),
            static_cast<unsigned long>(code),
            static_cast<unsigned long long>(rip), modName, static_cast<unsigned long long>(rva),
            static_cast<unsigned long long>(rcx), static_cast<unsigned long long>(rdx),
            static_cast<unsigned long long>(r8), static_cast<unsigned long long>(r9),
            static_cast<unsigned long long>(rax), static_cast<unsigned long long>(rsp),
            static_cast<unsigned long long>(info0), static_cast<unsigned long long>(info1)
        );
        if (len > 0) {
            DWORD wr = 0u;
            ::WriteFile(hFile, buf, static_cast<DWORD>(len), &wr, nullptr);
            ::FlushFileBuffers(hFile);
        }
        ::CloseHandle(hFile);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

bool ComputeHostPeKeyAndBounds(
    uintptr_t&   outBase,
    std::string& outKey,
    uintptr_t&   outImageSize,
    uintptr_t&   outTextStart,
    uintptr_t&   outTextEnd
) noexcept {
    outImageSize = 0u;
    outTextStart = 0u;
    outTextEnd   = 0u;
    HMODULE exe = ::GetModuleHandleW(nullptr);
    if (exe == nullptr) return false;
    outBase = reinterpret_cast<uintptr_t>(exe);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(exe);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        reinterpret_cast<const uint8_t*>(exe) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    outImageSize = static_cast<uintptr_t>(nt->OptionalHeader.SizeOfImage);

    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0u; i < nt->FileHeader.NumberOfSections; ++i) {
        if ((sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0u) {
            const uintptr_t sBeg = static_cast<uintptr_t>(sec[i].VirtualAddress);
            const uintptr_t sEnd = sBeg + static_cast<uintptr_t>(std::max(sec[i].Misc.VirtualSize, sec[i].SizeOfRawData));
            if (outTextStart == 0u || sBeg < outTextStart) outTextStart = sBeg;
            if (sEnd > outTextEnd) outTextEnd = sEnd;
        }
    }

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
    uintptr_t imageSize = 0u, textStart = 0u, textEnd = 0u;
    if (!ComputeHostPeKeyAndBounds(g_Off.moduleBase, g_Off.peKey, imageSize, textStart, textEnd)) return false;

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
        HostLogFmt("WARN", "[HostOffsets] offsets.json not found near %ls; PE=%s", g_DllDir.c_str(), g_Off.peKey.c_str());
        return false;
    }

    const std::string peNeedle = "\"" + g_Off.peKey + "\"";
    const size_t pePos = txt.find(peNeedle);
    if (pePos == std::string::npos) {
        HostLogFmt("WARN", "[HostOffsets] PE key %s not present in %ls", g_Off.peKey.c_str(), usedPath.c_str());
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
    ParseHexField(blk, "OverworldGenerator2d::ctor", g_Off.rvaOw2dGenCtor);
    ParseHexField(blk, "OverworldGenerator2d::dtor", g_Off.rvaOw2dGenDtor);
    ParseHexField(blk, "NetherGenerator::ctor", g_Off.rvaNetherGenCtor);
    ParseHexField(blk, "NetherGenerator::dtor", g_Off.rvaNetherGenDtor);
    ParseHexField(blk, "TheEndGenerator::ctor", g_Off.rvaEndGenCtor);
    ParseHexField(blk, "TheEndGenerator::dtor", g_Off.rvaEndGenDtor);
    ParseHexField(blk, "TheEndGenerator::getHeights", g_Off.rvaEndGenGetHeights);
    ParseHexField(blk, "FlatWorldGenerator::ctor", g_Off.rvaFlatGenCtor);
    ParseHexField(blk, "FlatWorldGenerator::dtor", g_Off.rvaFlatGenDtor);
    ParseHexField(blk, "ClimateParameters::sampleTargetPoint", g_Off.rvaSampleTargetPoint);
    ParseHexField(blk, "BiomeRTree::search", g_Off.rvaRTreeSearch);
    ParseHexField(blk, "LevelData::_getValue", g_Off.rvaLevelDataGetValue);
    ParseHexField(blk, "LevelData::sGeneratorKey", g_Off.rvaGenKey);
    ParseHexField(blk, "LevelData::sSpawnPosKey", g_Off.rvaSpawnKey);
    ParseHexField(blk, "BedrockBlockTypes::mAir", g_Off.rvaAirBlockTypeGlobal);

    ParseU32Field(blk, "dimLevel", g_Off.dimLevel);
    ParseU32Field(blk, "dimChunkSource", g_Off.dimChunkSource);
    ParseU32Field(blk, "dimWorldGenerator", g_Off.dimWorldGenerator);
    ParseU32Field(blk, "dimGetDimIdVidx", g_Off.dimGetDimIdVidx);
    ParseU32Field(blk, "csGetExistingChunkVidx", g_Off.csGetExistingChunkVidx);
    ParseU32Field(blk, "lcMin", g_Off.lcMin);
    ParseU32Field(blk, "lcMax", g_Off.lcMax);
    ParseU32Field(blk, "lcSubChunks", g_Off.lcSubChunks);
    ParseU32Field(blk, "lcSubChunkSize", g_Off.lcSubChunkSize);
    ParseU32Field(blk, "scBlocksReadPtr", g_Off.scBlocksReadPtr);
    ParseU32Field(blk, "levelGetSeed32Vidx", g_Off.levelGetSeed32Vidx);
    ParseU32Field(blk, "levelGetSeed64Vidx", g_Off.levelGetSeed64Vidx);
    ParseU32Field(blk, "levelGetLevelDataVidx", g_Off.levelGetLevelDataVidx);
    ParseU32Field(blk, "levelDataLevelName", g_Off.levelDataLevelName);
    ParseU32Field(blk, "levelDataFlatOptions", g_Off.levelDataFlatOptions);
    ParseU32Field(blk, "levelDataFastGenVal", g_Off.levelDataFastGenVal);
    ParseU32Field(blk, "levelDataFastGenFlag", g_Off.levelDataFastGenFlag);
    ParseU32Field(blk, "wgPrepareHeightsVidx", g_Off.wgPrepareHeightsVidx);
    ParseU32Field(blk, "wgGetBiomeSourceVidx", g_Off.wgGetBiomeSourceVidx);
    ParseU32Field(blk, "owGenPrelimSubobjOffset", g_Off.owGenPrelimSubobjOffset);
    ParseU32Field(blk, "owGenPrelimSurfVidx", g_Off.owGenPrelimSurfVidx);
    ParseU32Field(blk, "owGenGetBiomeSourceVidx", g_Off.owGenGetBiomeSourceVidx);
    ParseU32Field(blk, "netherGenBiomeSrcOffset", g_Off.netherGenBiomeSrcOffset);
    ParseU32Field(blk, "endGenBiomeSrcOffset", g_Off.endGenBiomeSrcOffset);
    ParseU32Field(blk, "flatGenPrototypeBlocksOffset", g_Off.flatGenPrototypeBlocksOffset);
    ParseU32Field(blk, "flatGenPrototypeHeightOffset", g_Off.flatGenPrototypeHeightOffset);
    ParseU32Field(blk, "flatGenBiomeSrcOffset", g_Off.flatGenBiomeSrcOffset);
    ParseU32Field(blk, "biomeSourceGetBiomeVidx", g_Off.biomeSourceGetBiomeVidx);
    ParseU32Field(blk, "biomeSrcClimatePtr", g_Off.biomeSrcClimatePtr);
    ParseU32Field(blk, "biomeSrcRTreeRoot", g_Off.biomeSrcRTreeRoot);
    ParseU32Field(blk, "biomeSrcRTreeIsLeaf", g_Off.biomeSrcRTreeIsLeaf);
    ParseU32Field(blk, "biomeSrcRTreeValid", g_Off.biomeSrcRTreeValid);
    ParseU32Field(blk, "rtreeNodeBiomePtr", g_Off.rtreeNodeBiomePtr);
    ParseU32Field(blk, "biomeIdOffset", g_Off.biomeIdOffset);
    ParseU32Field(blk, "biomeNameOffset", g_Off.biomeNameOffset);
    ParseU32Field(blk, "blockTypeOffset", g_Off.blockTypeOffset);
    ParseU32Field(blk, "blockTypeNameInfoOffset", g_Off.blockTypeNameInfoOffset);
    ParseU32Field(blk, "blockNameStrOffset", g_Off.blockNameStrOffset);

    // S-02: Validate all loaded code RVAs strictly lie within host executable (.text) bounds
    auto inText = [&](uintptr_t rva) noexcept -> bool {
        return rva != 0u && textEnd > textStart && rva >= textStart && rva < textEnd;
    };
    auto inImage = [&](uintptr_t rva) noexcept -> bool {
        return rva != 0u && rva < imageSize;
    };
    if (g_Off.rvaOw2dGenCtor != 0u && !inText(g_Off.rvaOw2dGenCtor)) g_Off.rvaOw2dGenCtor = 0u;
    if (g_Off.rvaOw2dGenDtor != 0u && !inText(g_Off.rvaOw2dGenDtor)) g_Off.rvaOw2dGenDtor = 0u;
    if (g_Off.rvaNetherGenCtor != 0u && !inText(g_Off.rvaNetherGenCtor)) g_Off.rvaNetherGenCtor = 0u;
    if (g_Off.rvaNetherGenDtor != 0u && !inText(g_Off.rvaNetherGenDtor)) g_Off.rvaNetherGenDtor = 0u;
    if (g_Off.rvaEndGenCtor != 0u && !inText(g_Off.rvaEndGenCtor)) g_Off.rvaEndGenCtor = 0u;
    if (g_Off.rvaEndGenDtor != 0u && !inText(g_Off.rvaEndGenDtor)) g_Off.rvaEndGenDtor = 0u;
    if (g_Off.rvaEndGenGetHeights != 0u && !inText(g_Off.rvaEndGenGetHeights)) g_Off.rvaEndGenGetHeights = 0u;
    if (g_Off.rvaFlatGenCtor != 0u && !inText(g_Off.rvaFlatGenCtor)) g_Off.rvaFlatGenCtor = 0u;
    if (g_Off.rvaFlatGenDtor != 0u && !inText(g_Off.rvaFlatGenDtor)) g_Off.rvaFlatGenDtor = 0u;
    if (g_Off.rvaSampleTargetPoint != 0u && !inText(g_Off.rvaSampleTargetPoint)) g_Off.rvaSampleTargetPoint = 0u;
    if (g_Off.rvaRTreeSearch != 0u && !inText(g_Off.rvaRTreeSearch)) g_Off.rvaRTreeSearch = 0u;
    if (g_Off.rvaLevelDataGetValue != 0u && !inText(g_Off.rvaLevelDataGetValue)) g_Off.rvaLevelDataGetValue = 0u;
    if (g_Off.rvaGenKey != 0u && !inImage(g_Off.rvaGenKey)) g_Off.rvaGenKey = 0u;
    if (g_Off.rvaSpawnKey != 0u && !inImage(g_Off.rvaSpawnKey)) g_Off.rvaSpawnKey = 0u;
    if (g_Off.rvaAirBlockTypeGlobal != 0u && !inImage(g_Off.rvaAirBlockTypeGlobal)) g_Off.rvaAirBlockTypeGlobal = 0u;

    g_Off.verified = inText(g_Off.rvaOwGenCtor) && inText(g_Off.rvaOwGenDtor) && inText(g_Off.rvaOwGenPrelimSurf);
    HostLogFmt("INFO", "[HostOffsets] PE=%s verified=%d text=[0x%llX..0x%llX] (owGenCtor=0x%llX owGenDtor=0x%llX prelimSurf=0x%llX targetPt=0x%llX rtree=0x%llX) from %ls",
               g_Off.peKey.c_str(), g_Off.verified ? 1 : 0,
               static_cast<unsigned long long>(textStart), static_cast<unsigned long long>(textEnd),
               static_cast<unsigned long long>(g_Off.rvaOwGenCtor),
               static_cast<unsigned long long>(g_Off.rvaOwGenDtor),
               static_cast<unsigned long long>(g_Off.rvaOwGenPrelimSurf),
               static_cast<unsigned long long>(g_Off.rvaSampleTargetPoint),
               static_cast<unsigned long long>(g_Off.rvaRTreeSearch),
               usedPath.c_str());
    return g_Off.verified;
}

// Safely reads MSVC x64 _MD std::string (SSO: _Bx[16] at +0, _Mysize at +16, _Myres at +24)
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
        if (sz > 0u && sz < 1024u && res >= sz && res < 65536u && ((res == 15u) || (res >= 16u))) {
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

// MUST ONLY BE CALLED SYNCHRONOUSLY ON THE OWNER THREAD (DetourOwGenCtor or NotifyActiveDimension)
// while levelPtr is guaranteed live on the call stack — NEVER from background worker threads!
bool TryExtractLevelMetadataSync(void* levelPtr, int32_t dimId, bool hasOwGen, BedrockHostWorldMetaV1& out) noexcept {
    out = {};
    out.structSize    = sizeof(BedrockHostWorldMetaV1);
    out.abiVersion    = BEDROCK_HOST_API_ABI_V1;
    out.generatorType = -1;
    out.dimensionId   = dimId;
    out.isLocalServer = hasOwGen ? 1u : 0u;
    if (!IsReadableUserMemory(levelPtr, 16u, 7u)) return false;

    __try {
        ++g_HostSehProbeDepth;
        void* const* lvlVtbl = *reinterpret_cast<void* const* const*>(levelPtr);
        // Validate vtable pointer lies inside Minecraft.Windows.exe image before indirect calls!
        const uintptr_t vtAddr = reinterpret_cast<uintptr_t>(lvlVtbl);
        if (vtAddr < g_Off.moduleBase || (vtAddr - g_Off.moduleBase) > 0x15000000ull || (vtAddr & 7u) != 0u ||
            !IsReadableUserMemory(lvlVtbl, (g_Off.levelGetLevelDataVidx + 1u) * 8u, 7u)) {
            --g_HostSehProbeDepth;
            return false;
        }

        // 1. 64-bit LevelSeed64 via verified ILevel::vtbl[136] (+0x440)
        using FnGetSeed64 = uint64_t* (__fastcall*)(const void*, uint64_t*);
        const uintptr_t fnSeedAddr = reinterpret_cast<uintptr_t>(lvlVtbl[g_Off.levelGetSeed64Vidx]);
        if (fnSeedAddr > g_Off.moduleBase && (fnSeedAddr - g_Off.moduleBase) < 0x11000000ull) {
            uint64_t seedOut = 0ull;
            reinterpret_cast<FnGetSeed64>(fnSeedAddr)(levelPtr, &seedOut);
            out.randomSeed = static_cast<int64_t>(seedOut);
        }

        // 2. LevelData* via verified ILevel::vtbl[174] (+0x570)
        using FnGetLevelData = void* (__fastcall*)(void*);
        void* ld = nullptr;
        const uintptr_t fnLdAddr = reinterpret_cast<uintptr_t>(lvlVtbl[g_Off.levelGetLevelDataVidx]);
        if (fnLdAddr > g_Off.moduleBase && (fnLdAddr - g_Off.moduleBase) < 0x11000000ull) {
            ld = reinterpret_cast<FnGetLevelData>(fnLdAddr)(levelPtr);
        }

        if (IsReadableUserMemory(ld, g_Off.levelDataFastGenFlag + 4u)) {
            const auto* ldBytes = static_cast<const uint8_t*>(ld);
            TryReadStdStringSafe(ldBytes + g_Off.levelDataLevelName, out.levelName, sizeof(out.levelName));
            if (g_Off.levelDataFlatOptions != 0u) {
                TryReadStdStringSafe(ldBytes + g_Off.levelDataFlatOptions, out.flatLayersJson, sizeof(out.flatLayersJson));
            }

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

        if (hasOwGen && (out.generatorType == 1 || out.generatorType < 0)) {
            out.hasGeneratorSampler |= BEDROCK_HOST_SAMPLER_OVERWORLD;
        }
        if (out.generatorType == 2) {
            out.hasGeneratorSampler |= BEDROCK_HOST_SAMPLER_FLAT;
        }
        --g_HostSehProbeDepth;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
        return false;
    }
}

void* TryReadPtrAtSafe(const void* base, uint32_t offset) noexcept {
    if (!IsReadableUserMemory(base, offset + 8u)) return nullptr;
    __try {
        ++g_HostSehProbeDepth;
        void* p = *reinterpret_cast<void* const*>(static_cast<const uint8_t*>(base) + offset);
        --g_HostSehProbeDepth;
        return p;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
        return nullptr;
    }
}

uint32_t ComputeSamplerMaskLocked() noexcept {
    uint32_t mask = 0u;
    if (g_OwGenPtr != nullptr)     mask |= (BEDROCK_HOST_SAMPLER_OVERWORLD | BEDROCK_HOST_SAMPLER_3D_EXACT);
    if (g_FlatGenPtr != nullptr)   mask |= BEDROCK_HOST_SAMPLER_FLAT;
    if (g_NetherGenPtr != nullptr) mask |= (BEDROCK_HOST_SAMPLER_NETHER | BEDROCK_HOST_SAMPLER_3D_EXACT);
    if (g_EndGenPtr != nullptr)    mask |= (BEDROCK_HOST_SAMPLER_END | BEDROCK_HOST_SAMPLER_3D_EXACT);
    return mask;
}

void* __fastcall DetourOwGenCtor(void* self, void* dim, uint64_t seed, void* biomeReg) {
    void* ret = g_OrigOwGenCtor(self, dim, seed, biomeReg);
    if (ret != nullptr && !IsProcessTerminating()) {
        const void* bs = TryQueryBiomeSourceSafe(ret);
        void* lvl = TryReadPtrAtSafe(dim, g_Off.dimLevel);

        // Extract immutable world metadata synchronously RIGHT NOW while server ILevel* is 100% live!
        BedrockHostWorldMetaV1 meta{};
        const bool gotMeta = (lvl != nullptr) && TryExtractLevelMetadataSync(lvl, 0, true, meta);
        if (!gotMeta) {
            meta.structSize          = sizeof(meta);
            meta.abiVersion          = BEDROCK_HOST_API_ABI_V1;
            meta.randomSeed          = static_cast<int64_t>(seed);
            meta.generatorType       = 1;
            meta.dimensionId         = 0;
            meta.isLocalServer       = 1u;
            meta.hasGeneratorSampler = BEDROCK_HOST_SAMPLER_OVERWORLD | BEDROCK_HOST_SAMPLER_3D_EXACT;
        } else if (meta.randomSeed == 0ll) {
            meta.randomSeed = static_cast<int64_t>(seed);
        }

        ::AcquireSRWLockExclusive(&g_GenLock);
        g_OwGenPtr       = ret;
        g_OwBiomeSrcPtr  = bs;
        g_OwIsMultinoise = true;
        g_LoggedSampleEpoch.store(0ull, std::memory_order_release);
        g_LoggedSampleV2Epoch[0].store(0ull, std::memory_order_release);
        const uint32_t mask = ComputeSamplerMaskLocked();
        ::ReleaseSRWLockExclusive(&g_GenLock);

        meta.hasGeneratorSampler |= mask;
        {
            std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
            g_CachedMeta    = meta;
            g_HasCachedMeta = true;
        }
        g_WorldEpoch.fetch_add(1ull, std::memory_order_acq_rel);
        HostLogFmt("INFO", "[HostWorldGen] Captured OverworldGeneratorMultinoise=%p dim=%p biomeSrc=%p world=\"%s\" seed=%lld gen=%d samplerMask=0x%X",
                   ret, dim, bs, meta.levelName, static_cast<long long>(meta.randomSeed),
                   meta.generatorType, meta.hasGeneratorSampler);
    }
    return ret;
}

void* __fastcall DetourOwGenDtor(void* self, uint32_t flags) {
    bool cleared = false;
    uint32_t mask = 0u;
    ::AcquireSRWLockExclusive(&g_GenLock);
    if (g_OwGenPtr == self) {
        g_OwGenPtr      = nullptr;
        g_OwBiomeSrcPtr = nullptr;
        g_LoggedSampleEpoch.store(0ull, std::memory_order_release);
        g_LoggedSampleV2Epoch[0].store(0ull, std::memory_order_release);
        cleared = true;
    }
    mask = ComputeSamplerMaskLocked();
    ::ReleaseSRWLockExclusive(&g_GenLock);
    if (cleared) {
        {
            std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
            g_CachedMeta.hasGeneratorSampler = mask;
            g_CachedMeta.isLocalServer = (mask != 0u) ? 1u : 0u;
        }
        g_WorldEpoch.fetch_add(1ull, std::memory_order_acq_rel);
        HostLogFmt("INFO", "[HostWorldGen] Released OverworldGeneratorMultinoise=%p (epoch=%llu)",
                   self, static_cast<unsigned long long>(g_WorldEpoch.load(std::memory_order_relaxed)));
    }
    return g_OrigOwGenDtor(self, flags);
}

void* __fastcall DetourOw2dGenCtor(void* self, void* dim, uint64_t seed, void* biomeReg) {
    void* ret = g_OrigOw2dGenCtor(self, dim, seed, biomeReg);
    if (ret != nullptr && !IsProcessTerminating()) {
        const void* bs = TryQueryBiomeSourceSafe(ret);
        ::AcquireSRWLockExclusive(&g_GenLock);
        g_OwGenPtr       = ret;
        g_OwBiomeSrcPtr  = bs;
        g_OwIsMultinoise = false;
        g_LoggedSampleV2Epoch[0].store(0ull, std::memory_order_release);
        const uint32_t mask = ComputeSamplerMaskLocked();
        ::ReleaseSRWLockExclusive(&g_GenLock);
        {
            std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
            g_CachedMeta.hasGeneratorSampler |= mask;
            g_CachedMeta.isLocalServer = 1u;
        }
        g_WorldEpoch.fetch_add(1ull, std::memory_order_acq_rel);
        HostLogFmt("INFO", "[HostWorldGen] Captured OverworldGenerator2d=%p biomeSrc=%p samplerMask=0x%X", ret, bs, mask);
    }
    return ret;
}

void* __fastcall DetourOw2dGenDtor(void* self, uint32_t flags) {
    bool cleared = false;
    uint32_t mask = 0u;
    ::AcquireSRWLockExclusive(&g_GenLock);
    if (g_OwGenPtr == self) {
        g_OwGenPtr      = nullptr;
        g_OwBiomeSrcPtr = nullptr;
        cleared = true;
    }
    mask = ComputeSamplerMaskLocked();
    ::ReleaseSRWLockExclusive(&g_GenLock);
    if (cleared) {
        std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
        g_CachedMeta.hasGeneratorSampler = mask;
    }
    return g_OrigOw2dGenDtor(self, flags);
}

void* __fastcall DetourNetherGenCtor(void* self, void* dim, uint64_t seed, void* biomeReg) {
    void* ret = g_OrigNetherGenCtor(self, dim, seed, biomeReg);
    if (ret != nullptr && !IsProcessTerminating()) {
        const void* bs = TryReadPtrAtSafe(ret, g_Off.netherGenBiomeSrcOffset);
        if (bs == nullptr) bs = TryQueryBiomeSourceSafe(ret);
        ::AcquireSRWLockExclusive(&g_GenLock);
        g_NetherGenPtr      = ret;
        g_NetherBiomeSrcPtr = bs;
        g_LoggedSampleV2Epoch[1].store(0ull, std::memory_order_release);
        const uint32_t mask = ComputeSamplerMaskLocked();
        ::ReleaseSRWLockExclusive(&g_GenLock);
        {
            std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
            g_CachedMeta.hasGeneratorSampler |= mask;
            g_CachedMeta.isLocalServer = 1u;
        }
        HostLogFmt("INFO", "[HostWorldGen] Captured NetherGenerator=%p dim=%p biomeSrc=%p samplerMask=0x%X", ret, dim, bs, mask);
    }
    return ret;
}

void* __fastcall DetourNetherGenDtor(void* self, uint32_t flags) {
    bool cleared = false;
    uint32_t mask = 0u;
    ::AcquireSRWLockExclusive(&g_GenLock);
    if (g_NetherGenPtr == self) {
        g_NetherGenPtr      = nullptr;
        g_NetherBiomeSrcPtr = nullptr;
        g_LoggedSampleV2Epoch[1].store(0ull, std::memory_order_release);
        cleared = true;
    }
    mask = ComputeSamplerMaskLocked();
    ::ReleaseSRWLockExclusive(&g_GenLock);
    if (cleared) {
        std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
        g_CachedMeta.hasGeneratorSampler = mask;
        HostLogFmt("INFO", "[HostWorldGen] Released NetherGenerator=%p", self);
    }
    return g_OrigNetherGenDtor(self, flags);
}

void* __fastcall DetourEndGenCtor(void* self, void* dim, uint64_t seed, void* biomeReg) {
    void* ret = g_OrigEndGenCtor(self, dim, seed, biomeReg);
    if (ret != nullptr && !IsProcessTerminating()) {
        const void* bs = TryReadPtrAtSafe(ret, g_Off.endGenBiomeSrcOffset);
        ::AcquireSRWLockExclusive(&g_GenLock);
        g_EndGenPtr = ret;
        g_LoggedSampleV2Epoch[2].store(0ull, std::memory_order_release);
        const uint32_t mask = ComputeSamplerMaskLocked();
        ::ReleaseSRWLockExclusive(&g_GenLock);
        {
            std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
            g_CachedMeta.hasGeneratorSampler |= mask;
            g_CachedMeta.isLocalServer = 1u;
        }
        HostLogFmt("INFO", "[HostWorldGen] Captured TheEndGenerator=%p dim=%p biomeSrc=%p samplerMask=0x%X", ret, dim, bs, mask);
    }
    return ret;
}

void* __fastcall DetourEndGenDtor(void* self, uint32_t flags) {
    bool cleared = false;
    uint32_t mask = 0u;
    ::AcquireSRWLockExclusive(&g_GenLock);
    if (g_EndGenPtr == self) {
        g_EndGenPtr = nullptr;
        g_LoggedSampleV2Epoch[2].store(0ull, std::memory_order_release);
        cleared = true;
    }
    mask = ComputeSamplerMaskLocked();
    ::ReleaseSRWLockExclusive(&g_GenLock);
    if (cleared) {
        std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
        g_CachedMeta.hasGeneratorSampler = mask;
        HostLogFmt("INFO", "[HostWorldGen] Released TheEndGenerator=%p", self);
    }
    return g_OrigEndGenDtor(self, flags);
}

void* __fastcall DetourFlatGenCtor(void* self, void* dim, uint64_t seed, void* flatJson) {
    void* ret = g_OrigFlatGenCtor(self, dim, seed, flatJson);
    if (ret != nullptr && !IsProcessTerminating()) {
        const void* bs = TryReadPtrAtSafe(ret, g_Off.flatGenBiomeSrcOffset);
        void* lvl = TryReadPtrAtSafe(dim, g_Off.dimLevel);
        BedrockHostWorldMetaV1 meta{};
        const bool gotMeta = (lvl != nullptr) && TryExtractLevelMetadataSync(lvl, 0, true, meta);
        ::AcquireSRWLockExclusive(&g_GenLock);
        g_FlatGenPtr = ret;
        const uint32_t mask = ComputeSamplerMaskLocked();
        ::ReleaseSRWLockExclusive(&g_GenLock);
        {
            std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
            if (gotMeta) g_CachedMeta = meta;
            g_CachedMeta.generatorType       = 2;
            g_CachedMeta.hasGeneratorSampler |= mask;
            g_CachedMeta.isLocalServer       = 1u;
            g_HasCachedMeta                  = true;
        }
        g_WorldEpoch.fetch_add(1ull, std::memory_order_acq_rel);
        HostLogFmt("INFO", "[HostWorldGen] Captured FlatWorldGenerator=%p biomeSrc=%p samplerMask=0x%X", ret, bs, mask);
    }
    return ret;
}

void* __fastcall DetourFlatGenDtor(void* self, uint32_t flags) {
    bool cleared = false;
    uint32_t mask = 0u;
    ::AcquireSRWLockExclusive(&g_GenLock);
    if (g_FlatGenPtr == self) {
        g_FlatGenPtr = nullptr;
        cleared = true;
    }
    mask = ComputeSamplerMaskLocked();
    ::ReleaseSRWLockExclusive(&g_GenLock);
    if (cleared) {
        std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
        g_CachedMeta.hasGeneratorSampler = mask;
        HostLogFmt("INFO", "[HostWorldGen] Released FlatWorldGenerator=%p", self);
    }
    return g_OrigFlatGenDtor(self, flags);
}

inline bool IsOceanOrRiverBiome(std::string_view biomeName) noexcept {
    return (biomeName.find("ocean") != std::string_view::npos) ||
           (biomeName.find("river") != std::string_view::npos);
}

uint8_t ClassifyBiomeTreeKind(
    std::string_view biomeName,
    int16_t          surfY,
    int16_t          seaLevel
) noexcept {
    // Never sprout generated trees on underwater terrain or Y<=63 shorelines/beaches/sandbars
    if (surfY < seaLevel || surfY <= 63) return 0u;
    auto has = [&](std::string_view sub) noexcept {
        return biomeName.find(sub) != std::string_view::npos;
    };
    if (has("ocean") || has("river") || has("beach") || has("desert") ||
        has("mushroom") || has("stony") || has("ice_spikes") ||
        has("jagged_peaks") || has("frozen_peaks") || has("snowy_slopes") ||
        has("snowy_plains") || has("ice_plains")) {
        return 0u;
    }
    if (has("badlands") || has("mesa")) {
        return has("wooded") ? BEDROCK_TREE_FOREST_OAK : BEDROCK_TREE_NONE;
    }
    if (has("cherry"))                                           return BEDROCK_TREE_CHERRY_GROVE;
    if (has("pale_garden"))                                      return BEDROCK_TREE_PALE_GARDEN;
    if (has("dark_forest") || has("roofed"))                     return BEDROCK_TREE_DARK_FOREST;
    if (has("jungle") || has("bamboo"))                          return BEDROCK_TREE_JUNGLE_EMERGENT;
    if (has("snowy_taiga") || has("cold_taiga") || has("grove")) return BEDROCK_TREE_SNOWY_TAIGA;
    if (has("mega_taiga") || has("redwood") || has("old_growth_pine") || has("old_growth_spruce")) {
        return BEDROCK_TREE_OLD_GROWTH_SPRUCE;
    }
    if (has("taiga") || has("spruce") || has("pine"))            return BEDROCK_TREE_TAIGA_SPRUCE;
    if (has("birch"))                                            return BEDROCK_TREE_BIRCH;
    if (has("swamp") || has("mangrove"))                         return BEDROCK_TREE_SWAMP_MANGROVE;
    if (has("savanna"))                                          return BEDROCK_TREE_SAVANNA_ACACIA;
    if (has("flower_forest"))                                    return BEDROCK_TREE_FLOWER_FOREST;
    if (has("forest"))                                           return BEDROCK_TREE_FOREST_OAK;
    if (has("extreme_hills") || has("windswept")) {
        return (surfY >= 118) ? BEDROCK_TREE_NONE : (has("plus_trees") || has("forest") ? BEDROCK_TREE_TAIGA_SPRUCE : BEDROCK_TREE_PLAINS_SPARSE);
    }
    if (has("plains") || has("meadow") || has("sunflower"))      return BEDROCK_TREE_PLAINS_SPARSE;
    return BEDROCK_TREE_PLAINS_SPARSE;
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
        if (has("warm_ocean"))                    outRgb24 = 0x2898C4u;
        else if (has("lukewarm_ocean"))           outRgb24 = 0x2A80B8u;
        else if (has("cold_ocean"))               outRgb24 = 0x224688u;
        else if (has("swamp") || has("mangrove")) outRgb24 = 0x4A6B52u;
        else                                      outRgb24 = 0x2B5EA8u;
        return;
    }

    // Check stone_beach / stony / cold_beach BEFORE generic beach so Stony Shore & Snowy Beach match 1:1!
    if (has("stone_beach") || has("stony") || has("windswept_gravelly") ||
        (surfY >= 118 && (has("windswept") || has("extreme_hills")))) {
        outClass = BEDROCK_SURFACE_STONE;
        outRgb24 = 0x7D7E80u;
        return;
    }
    if (has("snow") || has("frozen") || has("ice") || has("cold_taiga") || has("cold_beach") ||
        has("jagged_peaks") || has("grove") ||
        (surfY >= 145 && (has("peaks") || has("slopes") || has("mountain")))) {
        outClass = has("ice_spikes") ? BEDROCK_SURFACE_ICE : BEDROCK_SURFACE_SNOW;
        outRgb24 = has("ice_spikes") ? 0xA4D6F6u : 0xEFF5F9u;
        return;
    }
    if (has("desert") || has("beach")) {
        outClass = BEDROCK_SURFACE_SAND;
        outRgb24 = 0xDBD3A0u;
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
    if (has("mushroom")) {
        outClass = BEDROCK_SURFACE_MYCELIUM;
        outRgb24 = 0x6F6265u;
        return;
    }
    if (has("mangrove")) {
        outClass = BEDROCK_SURFACE_MUD;
        outRgb24 = 0x6A7039u;
        return;
    }
    if (has("mega_taiga") || has("redwood") || has("old_growth_pine") || has("old_growth_spruce")) {
        outClass = BEDROCK_SURFACE_PODZOL;
        outRgb24 = 0x74562Eu;
        return;
    }

    // Accurate Bedrock biome grass saturation across the 8ch seam (matches BlockColorTable.h & live VibrantPT biome tint)
    outClass = BEDROCK_SURFACE_GRASS;
    if (has("savanna"))                           outRgb24 = 0xBFB755u;
    else if (has("jungle") || has("bamboo"))      outRgb24 = 0x59C93Cu;
    else if (has("swamp"))                        outRgb24 = 0x6A7039u;
    else if (has("taiga") || has("spruce"))       outRgb24 = 0x86B783u;
    else if (has("extreme_hills") || has("windswept")) outRgb24 = 0x8AB689u;
    else if (has("birch"))                        outRgb24 = 0x88BB67u;
    else if (has("dark_forest") || has("roofed")) outRgb24 = 0x507A32u;
    else if (has("cherry"))                       outRgb24 = 0xB6DB61u;
    else if (has("pale_garden"))                  outRgb24 = 0x778272u;
    else if (has("meadow"))                       outRgb24 = 0x83BB6Du;
    else if (has("forest"))                       outRgb24 = 0x79C05Au;
    else                                          outRgb24 = 0x91BD59u;
}

struct StdOptionalShort {
    int16_t value;
    uint8_t hasValue;
    uint8_t pad;
};
static_assert(sizeof(StdOptionalShort) == 4u, "StdOptionalShort must match MSVC std::optional<short>");

struct BlockPosRaw {
    int32_t x;
    int32_t y;
    int32_t z;
};

struct TargetPointRaw {
    int64_t v[12]; // [0..5] = [temp, humid, cont, eros, depth, weird]*10000; [6..11] = duplicate point for RTree
};
static_assert(sizeof(TargetPointRaw) == 96u, "TargetPointRaw must match 1.26.7101.0 TargetPoint (0x07EBADB0)");

struct RTreeSearchStateRaw {
    const void* bestNode;
    int64_t     bestDist;
};

struct GetBiomeOptionsRaw {
    int32_t  x;
    int32_t  y;
    int32_t  z;
    uint32_t pad[5];
};

inline int32_t FloorDiv4(int32_t v) noexcept {
    return (v >= 0) ? (v >> 2) : -(((-v) + 3) >> 2);
}

// 100% Lock-Free 1:1 Mojang Overworld Terrain + Biome Sampler (verified on 6B1C57C1_149EE000):
//   - ClimateParameters::sampleTargetPoint (0x07F320C0) at y=0 computes depth(y=0) = 1.0 + TerrainShaper::offset,
//     giving exact 1-block-precise surfaceY = round(depth(y=0) * 128.0) without getPreliminarySurfaceLevel's
//     conservative -90/+50 lower-bound bias (~14 blocks too low, quantized to 8-block steps).
//   - Updates TargetPoint.depth to evalY = max(surfaceY, 62) and queries BiomeRTree::search (0x07EBC870)
//     completely lock-free (zero MultinoiseBiomeSource spinlock contention, zero heap allocations).
bool SampleOverworldQuartSafe(
    const void*                 owGen,
    const void*                 biomeSrc,
    int32_t                     qx,
    int32_t                     qz,
    BedrockHostTerrainSampleV1& outSample,
    char*                       outBiomeName,
    size_t                      outBiomeNameCap
) noexcept {
    outSample = {};
    if (outBiomeName != nullptr && outBiomeNameCap > 0u) outBiomeName[0] = '\0';
    if (owGen == nullptr) return false;
    __try {
        ++g_HostSehProbeDepth;
        constexpr int16_t kBedrockSeaLevel = 62; // Verified: topmost Overworld water block in 1.26.7101.0 is Y=62 (top face 63.0)
        int16_t  surfY   = kBedrockSeaLevel;
        uint16_t biomeId = 1u;
        char     biomeNameBuf[96]{};
        bool     gotHeight = false;

        // Primary path: Lock-free ClimateParameters::sampleTargetPoint (0x07F320C0) + BiomeRTree::search (0x07EBC870)
        if (biomeSrc != nullptr && g_Off.rvaSampleTargetPoint != 0u && g_Off.rvaRTreeSearch != 0u &&
            IsReadableUserMemory(biomeSrc, g_Off.biomeSrcRTreeValid + 1u)) {
            const auto* bsBytes = static_cast<const uint8_t*>(biomeSrc);
            const void* climatePtr = *reinterpret_cast<const void* const*>(bsBytes + g_Off.biomeSrcClimatePtr);
            if (IsReadableUserMemory(climatePtr, 0x390u)) {
                using FnSampleTargetPt = TargetPointRaw* (__fastcall*)(const void*, TargetPointRaw*, const BlockPosRaw*);
                using FnRTreeSearch    = void (__fastcall*)(const void*, const int64_t*, RTreeSearchStateRaw*);
                auto fnSample = reinterpret_cast<FnSampleTargetPt>(g_Off.moduleBase + g_Off.rvaSampleTargetPoint);
                auto fnSearch = reinterpret_cast<FnRTreeSearch>(g_Off.moduleBase + g_Off.rvaRTreeSearch);

                const BlockPosRaw posY0{ qx * 4 + 2, 0, qz * 4 + 2 };
                TargetPointRaw pt{};
                fnSample(climatePtr, &pt, &posY0);

                // depth(y=0) = 1.0 - 0/128 + offset = 1.0 + offset  =>  exact zero-density Y = depth(y=0) * 128.0
                const double depthAtY0 = static_cast<double>(pt.v[4]) / 10000.0;
                const int32_t exactY   = std::clamp<int32_t>(static_cast<int32_t>(std::lround(depthAtY0 * 128.0)), -64, 319);
                surfY     = static_cast<int16_t>(exactY);
                gotHeight = true;

                // Evaluate biome at exact surface depth (max(exactY, seaLevel)) with zero extra noise calls
                const int32_t evalY     = std::max<int32_t>(exactY, kBedrockSeaLevel);
                const double  surfDepth = depthAtY0 - static_cast<double>(evalY) / 128.0;
                const int64_t depthQ    = static_cast<int64_t>(surfDepth * 10000.0);
                pt.v[4]  = depthQ;
                pt.v[10] = depthQ;

                if (bsBytes[g_Off.biomeSrcRTreeValid] == 1u) {
                    const void* rtreeRoot = bsBytes + g_Off.biomeSrcRTreeRoot;
                    const void* bestNode  = nullptr;
                    if (bsBytes[g_Off.biomeSrcRTreeIsLeaf] != 0u) {
                        bestNode = rtreeRoot;
                    } else {
                        RTreeSearchStateRaw st{ nullptr, 0x7FFFFFFFFFFFFFFFLL };
                        fnSearch(rtreeRoot, &pt.v[6], &st);
                        bestNode = st.bestNode;
                    }
                    if (IsReadableUserMemory(bestNode, g_Off.rtreeNodeBiomePtr + 8u)) {
                        const void* biome = *reinterpret_cast<const void* const*>(
                            static_cast<const uint8_t*>(bestNode) + g_Off.rtreeNodeBiomePtr);
                        if (IsReadableUserMemory(biome, g_Off.biomeNameOffset + 32u)) {
                            const auto* bb = static_cast<const uint8_t*>(biome);
                            biomeId = *reinterpret_cast<const uint16_t*>(bb + g_Off.biomeIdOffset);
                            if (!TryReadStdStringSafe(bb + g_Off.biomeNameOffset, biomeNameBuf, sizeof(biomeNameBuf))) {
                                // Fallback: try HashedString (+8) if direct string failed
                                TryReadStdStringSafe(bb + g_Off.biomeNameOffset + 8u, biomeNameBuf, sizeof(biomeNameBuf));
                            }
                        }
                    }
                }
            }
        }

        // Canonical Bedrock biome-ID fallback if Biome::mName string was empty/unreadable (eliminates "<unnamed>")
        if (biomeNameBuf[0] == '\0') {
            const char* idName = nullptr;
            switch (biomeId) {
            case 0u: case 24u: case 42u: case 43u: idName = "ocean"; break;
            case 44u: case 47u: idName = "warm_ocean"; break;
            case 45u: case 48u: idName = "lukewarm_ocean"; break;
            case 46u: case 49u: idName = "cold_ocean"; break;
            case 10u: case 50u: idName = "frozen_ocean"; break;
            case 1u: case 129u: idName = "plains"; break;
            case 2u: case 17u: case 130u: idName = "desert"; break;
            case 3u: case 34u: case 131u: case 162u: idName = "extreme_hills"; break;
            case 4u: case 18u: idName = "forest"; break;
            case 132u: idName = "flower_forest"; break;
            case 5u: case 19u: case 133u: idName = "taiga"; break;
            case 30u: case 31u: case 158u: idName = "cold_taiga"; break;
            case 32u: case 33u: case 160u: case 161u: idName = "mega_taiga"; break;
            case 6u: case 134u: idName = "swampland"; break;
            case 7u: idName = "river"; break;
            case 11u: idName = "frozen_river"; break;
            case 12u: case 13u: case 140u: idName = "ice_plains"; break;
            case 14u: case 15u: idName = "mushroom_island"; break;
            case 16u: idName = "beach"; break;
            case 25u: idName = "stone_beach"; break;
            case 26u: idName = "cold_beach"; break;
            case 21u: case 22u: case 23u: case 149u: case 151u: case 168u: case 169u: idName = "jungle"; break;
            case 27u: case 28u: case 155u: case 156u: idName = "birch_forest"; break;
            case 29u: case 157u: idName = "roofed_forest"; break;
            case 35u: case 36u: case 163u: case 164u: idName = "savanna"; break;
            case 37u: case 38u: case 39u: case 165u: case 166u: case 167u: idName = "mesa"; break;
            case 182u: idName = "meadow"; break;
            case 183u: idName = "grove"; break;
            case 184u: idName = "snowy_slopes"; break;
            case 185u: idName = "jagged_peaks"; break;
            case 186u: idName = "frozen_peaks"; break;
            case 187u: idName = "stony_peaks"; break;
            case 191u: idName = "mangrove_swamp"; break;
            case 192u: idName = "cherry_grove"; break;
            case 193u: idName = "pale_garden"; break;
            default: break;
            }
            if (idName != nullptr) {
                std::snprintf(biomeNameBuf, sizeof(biomeNameBuf), "%s", idName);
            }
        }

        // Fallback path (only if sampleTargetPoint RVA unavailable): getPreliminarySurfaceLevel + conservative bias restore
        if (!gotHeight) {
            const uint8_t* prelimSubobj = static_cast<const uint8_t*>(owGen) + g_Off.owGenPrelimSubobjOffset;
            void* const* secVtbl = *reinterpret_cast<void* const* const*>(prelimSubobj);
            using FnPrelimSurf = StdOptionalShort* (__fastcall*)(const void*, StdOptionalShort*, uint64_t);
            auto fnSurf = reinterpret_cast<FnPrelimSurf>(secVtbl[g_Off.owGenPrelimSurfVidx]);

            const uint64_t packedDiv4 =
                (static_cast<uint64_t>(static_cast<uint32_t>(qz)) << 32u) |
                static_cast<uint64_t>(static_cast<uint32_t>(qx));
            StdOptionalShort opt{};
            fnSurf(prelimSubobj, &opt, packedDiv4);
            if (opt.hasValue == 0u || opt.value == 0x7FFF || opt.value < -64 || opt.value > 384) {
                --g_HostSehProbeDepth;
                return false;
            }
            surfY = static_cast<int16_t>(std::clamp<int32_t>(static_cast<int32_t>(opt.value) + 14, -64, 319));
            if (biomeSrc != nullptr) {
                void* const* bsVtbl = *reinterpret_cast<void* const* const*>(biomeSrc);
                using FnGetBiome = const void* (__fastcall*)(const void*, const GetBiomeOptionsRaw*);
                auto fnBiome = reinterpret_cast<FnGetBiome>(bsVtbl[g_Off.biomeSourceGetBiomeVidx]);
                if (fnBiome != nullptr) {
                    GetBiomeOptionsRaw opts{};
                    opts.x = qx * 4 + 2;
                    opts.y = std::max<int32_t>(surfY, kBedrockSeaLevel);
                    opts.z = qz * 4 + 2;
                    const void* biome = fnBiome(biomeSrc, &opts);
                    if (IsReadableUserMemory(biome, g_Off.biomeNameOffset + 32u)) {
                        const auto* bb = static_cast<const uint8_t*>(biome);
                        biomeId = *reinterpret_cast<const uint16_t*>(bb + g_Off.biomeIdOffset);
                        TryReadStdStringSafe(bb + g_Off.biomeNameOffset, biomeNameBuf, sizeof(biomeNameBuf));
                    }
                }
            }
        }

        if (outBiomeName != nullptr && outBiomeNameCap > 0u && biomeNameBuf[0] != '\0') {
            std::snprintf(outBiomeName, outBiomeNameCap, "%s", biomeNameBuf);
        }

        // Coastal Y=62 shoreline parity + +1 dry-land surface-layer alignment (verified across 38,829 dry cols: median=+1):
        // In Bedrock 1.26, Y=62 is the topmost water block and Y=63 is dry coastal land.
        // Only ocean/river biomes at surfY<=62 are UNDERWATER; dry land biomes at Y=61..62 stay dry land (Y=63),
        // and dry land >= 63 gains +1 block to match SurfaceBuilder's topmost grass/dirt layer.
        const std::string_view biomeSv(biomeNameBuf);
        const bool isWaterBiome = IsOceanOrRiverBiome(biomeSv);
        if (!isWaterBiome && surfY >= 61 && surfY <= kBedrockSeaLevel) {
            surfY = 63;
        } else if (isWaterBiome && surfY == kBedrockSeaLevel) {
            surfY = 61; // Strictly < kBedrockSeaLevel so ExpandCoarseSamplesTo64x64 preserves water cleanly
        } else if (surfY > kBedrockSeaLevel) {
            surfY = static_cast<int16_t>(std::min<int32_t>(static_cast<int32_t>(surfY) + 1, 319));
        }
        const bool isUnderwater = (surfY < kBedrockSeaLevel);

        uint8_t surfClass = BEDROCK_SURFACE_GRASS;
        uint32_t rgb24    = 0x79AE4Eu;
        ClassifyBiomeSurface(biomeSv, surfY, kBedrockSeaLevel, surfClass, rgb24);
        const uint8_t treeKind = ClassifyBiomeTreeKind(biomeSv, surfY, kBedrockSeaLevel);

        outSample.surfaceY     = surfY;
        outSample.seaLevel     = kBedrockSeaLevel;
        outSample.biomeId      = biomeId;
        outSample.surfaceClass = surfClass;
        outSample.flags        = static_cast<uint8_t>(
                                     BEDROCK_SAMPLE_FLAG_VALID | BEDROCK_SAMPLE_FLAG_BIOME_RGB |
                                     (isUnderwater ? BEDROCK_SAMPLE_FLAG_UNDERWATER : 0u) |
                                     ((treeKind & 0x0Fu) << 4u));
        outSample.rgb24        = rgb24;
        --g_HostSehProbeDepth;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
        return false;
    }
}

void ParseFlatSurfaceSummary(const char* flatJson, int16_t& outSurfY, uint8_t& outClass, uint32_t& outRgb) noexcept {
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
        yTop += cnt;
        if (bname.find("air") == std::string_view::npos) {
            lastBlock.assign(bname.data(), bname.size());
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

bool TryReadBlockShortNameSafe(const void* blkPtr, char* outName, size_t outCap) noexcept {
    if (blkPtr == nullptr || outName == nullptr || outCap == 0u) return false;
    outName[0] = '\0';
    __try {
        ++g_HostSehProbeDepth;
        bool ok = false;
        if (IsReadableUserMemory(blkPtr, g_Off.blockTypeOffset + 8u)) {
            const void* bt = *reinterpret_cast<const void* const*>(
                static_cast<const uint8_t*>(blkPtr) + g_Off.blockTypeOffset);
            if (IsReadableUserMemory(bt, g_Off.blockTypeNameInfoOffset + g_Off.blockNameStrOffset + 32u)) {
                char rawBuf[96]{};
                const uint8_t* strPtr = static_cast<const uint8_t*>(bt) + g_Off.blockTypeNameInfoOffset + g_Off.blockNameStrOffset;
                if (TryReadStdStringSafe(strPtr, rawBuf, sizeof(rawBuf)) && rawBuf[0] != '\0') {
                    std::string_view sv(rawBuf);
                    if (sv.size() > 10u && sv.substr(0u, 10u) == "minecraft:") sv.remove_prefix(10u);
                    const size_t n = std::min(sv.size(), outCap - 1u);
                    std::memcpy(outName, sv.data(), n);
                    outName[n] = '\0';
                    ok = (n > 0u);
                }
            }
        }
        --g_HostSehProbeDepth;
        return ok;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
        outName[0] = '\0';
        return false;
    }
}

// Reads live FlatWorldGenerator::mPrototype BlockVolume (offset flatGenPrototypeBlocksOffset, height at flatGenPrototypeHeightOffset)
// directly under SEH to obtain the exact topmost non-air block height, class, and active-pack RGB.
bool TryReadFlatPrototypeSurfaceLocked(
    const void* flatGen,
    int16_t&    outSurfY,
    uint8_t&    outClass,
    uint32_t&   outTopRgb,
    uint32_t&   outSideRgb,
    uint8_t&    outSpanFlags
) noexcept {
    if (flatGen == nullptr || g_Off.flatGenPrototypeBlocksOffset == 0u || g_Off.flatGenPrototypeHeightOffset == 0u) {
        return false;
    }
    const size_t needBytes = std::max(g_Off.flatGenPrototypeBlocksOffset + 24u, g_Off.flatGenPrototypeHeightOffset + 4u);
    if (!IsReadableUserMemory(flatGen, needBytes)) return false;

    const void* const* blocksPtr = nullptr;
    uint32_t protoH = 0u;
    size_t protoCount = 0u;
    __try {
        ++g_HostSehProbeDepth;
        const auto* fg = static_cast<const uint8_t*>(flatGen);
        blocksPtr  = *reinterpret_cast<const void* const* const*>(fg + g_Off.flatGenPrototypeBlocksOffset);
        protoCount = *reinterpret_cast<const size_t*>(fg + g_Off.flatGenPrototypeBlocksOffset + 8u);
        protoH     = *reinterpret_cast<const uint32_t*>(fg + g_Off.flatGenPrototypeHeightOffset);
        --g_HostSehProbeDepth;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
        return false;
    }

    if (blocksPtr == nullptr || protoH == 0u || protoH > 512u) return false;
    // Handle both BlockVolume (count = W*H*D) and MSVC std::vector<const Block*> (second word = end pointer)
    const size_t vecElemCount = (protoCount > reinterpret_cast<uintptr_t>(blocksPtr))
        ? ((protoCount - reinterpret_cast<uintptr_t>(blocksPtr)) / sizeof(const void*))
        : protoCount;
    const uint32_t scanH = static_cast<uint32_t>(std::min<size_t>(protoH, vecElemCount));
    if (scanH == 0u || !IsReadableUserMemory(blocksPtr, static_cast<size_t>(scanH) * sizeof(const void*))) return false;

    const void* topBlk = nullptr;
    int32_t topIdx = -1;
    char topName[96]{};
    __try {
        ++g_HostSehProbeDepth;
        for (int32_t y = static_cast<int32_t>(scanH) - 1; y >= 0; --y) {
            const void* blk = blocksPtr[y];
            if (blk == nullptr) continue;
            char nm[96]{};
            if (!TryReadBlockShortNameSafe(blk, nm, sizeof(nm))) continue;
            const std::string_view sv(nm);
            if (sv == "air" || sv == "cave_air" || sv == "void_air") continue;
            topBlk = blk;
            topIdx = y;
            std::memcpy(topName, nm, sizeof(topName));
            break;
        }
        --g_HostSehProbeDepth;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
        return false;
    }

    if (topBlk == nullptr || topIdx < 0) return false;
    constexpr int32_t kFlatMinY = -64;
    outSurfY = static_cast<int16_t>(std::clamp(kFlatMinY + topIdx, -64, 319));

    const std::string_view sv(topName);
    const auto& reg = BlockVisualRegistry::Instance();
    outSpanFlags = BEDROCK_SPAN_FLAG_SOLID;
    if (sv.find("water") != std::string_view::npos) {
        outClass = BEDROCK_SURFACE_WATER;
        outSpanFlags = BEDROCK_SPAN_FLAG_WATER;
    } else if (sv.find("red_sand") != std::string_view::npos) {
        outClass = BEDROCK_SURFACE_RED_SAND;
    } else if (sv.find("sand") != std::string_view::npos) {
        outClass = BEDROCK_SURFACE_SAND;
    } else if (sv.find("snow") != std::string_view::npos) {
        outClass = BEDROCK_SURFACE_SNOW;
    } else if (sv.find("ice") != std::string_view::npos) {
        outClass = BEDROCK_SURFACE_ICE;
    } else if (sv.find("podzol") != std::string_view::npos) {
        outClass = BEDROCK_SURFACE_PODZOL;
    } else if (sv.find("mycelium") != std::string_view::npos) {
        outClass = BEDROCK_SURFACE_MYCELIUM;
    } else if (sv.find("mud") != std::string_view::npos) {
        outClass = BEDROCK_SURFACE_MUD;
    } else if (sv.find("gravel") != std::string_view::npos) {
        outClass = BEDROCK_SURFACE_GRAVEL;
    } else if (sv.find("terracotta") != std::string_view::npos) {
        outClass = BEDROCK_SURFACE_TERRACOTTA;
    } else if (sv.find("grass") != std::string_view::npos) {
        outClass = BEDROCK_SURFACE_GRASS;
        outSpanFlags = static_cast<uint8_t>(BEDROCK_SPAN_FLAG_SOLID | BEDROCK_SPAN_FLAG_GRASS_SIDE);
    } else {
        outClass = BEDROCK_SURFACE_STONE;
    }
    const char* lookupName = (sv == "grass_block") ? "grass" : topName;
    outTopRgb  = reg.ResolveBlockTopRgb(lookupName, (outClass == BEDROCK_SURFACE_GRASS) ? 0x79AE4Eu : 0x7D7E80u);
    outSideRgb = reg.ResolveBlockSideRgb(lookupName, outTopRgb);
    return true;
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

// Lock-safe POD read ONLY — ZERO virtual calls on ILevel* from worker threads!
int32_t Api_GetWorldMetadata(BedrockHostWorldMetaV1* outMeta) {
    if (outMeta == nullptr || outMeta->structSize < sizeof(BedrockHostWorldMetaV1)) return 0;
    std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
    if (!g_HasCachedMeta) {
        *outMeta = {};
        outMeta->structSize    = sizeof(BedrockHostWorldMetaV1);
        outMeta->abiVersion    = BEDROCK_HOST_API_ABI_V1;
        outMeta->generatorType = -1;
        outMeta->dimensionId   = g_ActiveDimId.load(std::memory_order_acquire);
        return 0;
    }
    *outMeta = g_CachedMeta;
    outMeta->dimensionId = g_ActiveDimId.load(std::memory_order_acquire);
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
    if (dimId != 0) return 0;

    BedrockHostWorldMetaV1 meta{};
    meta.structSize = sizeof(meta);
    const bool haveMeta = (Api_GetWorldMetadata(&meta) != 0);

    // 1. Flat world exact analytic path (prefer live FlatWorldGenerator::mPrototype BlockVolume!)
    if ((haveMeta && meta.generatorType == 2) || g_FlatGenPtr != nullptr) {
        int16_t flatY = -60;
        uint8_t flatCls = BEDROCK_SURFACE_GRASS;
        uint32_t flatRgb = 0x79AE4Eu;
        uint32_t flatSideRgb = 0x866043u;
        uint8_t  flatSpanFlags = BEDROCK_SPAN_FLAG_SOLID;
        bool gotProto = false;
        ::AcquireSRWLockShared(&g_GenLock);
        if (g_FlatGenPtr != nullptr) {
            gotProto = TryReadFlatPrototypeSurfaceLocked(g_FlatGenPtr, flatY, flatCls, flatRgb, flatSideRgb, flatSpanFlags);
        }
        ::ReleaseSRWLockShared(&g_GenLock);
        if (!gotProto) {
            ParseFlatSurfaceSummary(meta.flatLayersJson, flatY, flatCls, flatRgb);
        }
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

    // 2. Real Mojang OverworldGeneratorMultinoise + MultinoiseBiomeSource path
    // Deduplicate to unique 4-block biome quarts (qx = wx >> 2, qz = wz >> 2) — 16x fewer calls at DL0, 4x fewer at DL1!
    const uint64_t startEpoch = g_WorldEpoch.load(std::memory_order_acquire);
    ::AcquireSRWLockShared(&g_GenLock);
    const void* owGen    = g_OwGenPtr;
    const void* biomeSrc = g_OwBiomeSrcPtr;
    if (owGen == nullptr || !g_Off.verified) {
        ::ReleaseSRWLockShared(&g_GenLock);
        return 0;
    }

    const int32_t halfStep = static_cast<int32_t>(stepBlocks / 2u);
    uint32_t validCount = 0u;
    uint32_t quartEvals = 0u;
    bool     gotFirstDiag = false;
    int32_t  firstX = originBlockX, firstZ = originBlockZ;
    int16_t  firstSurfY = 0;
    char     firstBiomeName[96]{};

    if (stepBlocks < 4u) {
        // Quart-deduplicated + bilinear-smoothed height sampling for DL0 (17x17=289 quarts) and DL1:
        // eliminates 4x4 boxy stair-stepping on hills right outside the 8ch native border while keeping crisp water/biomes!
        const int32_t minQx = FloorDiv4(originBlockX + halfStep);
        const int32_t minQz = FloorDiv4(originBlockZ + halfStep);
        const int32_t maxQx = FloorDiv4(originBlockX + static_cast<int32_t>((gridDim - 1u) * stepBlocks) + halfStep) + 1;
        const int32_t maxQz = FloorDiv4(originBlockZ + static_cast<int32_t>((gridDim - 1u) * stepBlocks) + halfStep) + 1;
        const uint32_t qW   = static_cast<uint32_t>(std::max<int32_t>(2, maxQx - minQx + 1));
        const uint32_t qH   = static_cast<uint32_t>(std::max<int32_t>(2, maxQz - minQz + 1));

        std::vector<BedrockHostTerrainSampleV1> qCache(static_cast<size_t>(qW) * static_cast<size_t>(qH));
        for (uint32_t qzi = 0u; qzi < qH; ++qzi) {
            if (g_WorldEpoch.load(std::memory_order_acquire) != startEpoch) break;
            for (uint32_t qxi = 0u; qxi < qW; ++qxi) {
                BedrockHostTerrainSampleV1 qs{};
                char bName[96]{};
                const int32_t qx = minQx + static_cast<int32_t>(qxi);
                const int32_t qz = minQz + static_cast<int32_t>(qzi);
                if (SampleOverworldQuartSafe(owGen, biomeSrc, qx, qz, qs, !gotFirstDiag ? bName : nullptr, sizeof(bName))) {
                    qCache[static_cast<size_t>(qzi) * qW + qxi] = qs;
                    if (!gotFirstDiag) {
                        gotFirstDiag = true;
                        firstX = qx * 4; firstZ = qz * 4; firstSurfY = qs.surfaceY;
                        std::snprintf(firstBiomeName, sizeof(firstBiomeName), "%s", bName);
                    }
                }
                if ((++quartEvals & 63u) == 0u) {
                    ::SwitchToThread();
                }
            }
        }
        for (uint32_t gz = 0u; gz < gridDim; ++gz) {
            const int32_t  wz  = originBlockZ + static_cast<int32_t>(gz * stepBlocks) + halfStep;
            const int32_t  qz  = FloorDiv4(wz);
            const uint32_t qz0 = static_cast<uint32_t>(std::clamp<int32_t>(qz - minQz, 0, static_cast<int32_t>(qH) - 1));
            const uint32_t qz1 = std::min(qz0 + 1u, qH - 1u);
            const float    fz  = std::clamp((static_cast<float>(wz) - static_cast<float>(qz * 4 + 2)) * 0.25f, 0.0f, 1.0f);
            for (uint32_t gx = 0u; gx < gridDim; ++gx) {
                const int32_t  wx  = originBlockX + static_cast<int32_t>(gx * stepBlocks) + halfStep;
                const int32_t  qx  = FloorDiv4(wx);
                const uint32_t qx0 = static_cast<uint32_t>(std::clamp<int32_t>(qx - minQx, 0, static_cast<int32_t>(qW) - 1));
                const uint32_t qx1 = std::min(qx0 + 1u, qW - 1u);
                const float    fx  = std::clamp((static_cast<float>(wx) - static_cast<float>(qx * 4 + 2)) * 0.25f, 0.0f, 1.0f);

                const auto& qs = qCache[static_cast<size_t>(qz0) * qW + qx0];
                BedrockHostTerrainSampleV1 dst = qs;
                if ((qs.flags & BEDROCK_SAMPLE_FLAG_VALID) != 0u) {
                    const auto& s10 = qCache[static_cast<size_t>(qz0) * qW + qx1];
                    const auto& s01 = qCache[static_cast<size_t>(qz1) * qW + qx0];
                    const auto& s11 = qCache[static_cast<size_t>(qz1) * qW + qx1];
                    const float y00 = static_cast<float>(qs.surfaceY);
                    const float y10 = ((s10.flags & BEDROCK_SAMPLE_FLAG_VALID) != 0u) ? static_cast<float>(s10.surfaceY) : y00;
                    const float y01 = ((s01.flags & BEDROCK_SAMPLE_FLAG_VALID) != 0u) ? static_cast<float>(s01.surfaceY) : y00;
                    const float y11 = ((s11.flags & BEDROCK_SAMPLE_FLAG_VALID) != 0u) ? static_cast<float>(s11.surfaceY) : y00;
                    const float y0  = y00 + (y10 - y00) * fx;
                    const float y1  = y01 + (y11 - y01) * fx;
                    int32_t interpY = std::clamp<int32_t>(static_cast<int32_t>(std::lround(y0 + (y1 - y0) * fz)), -64, 319);
                    // Preserve crisp dry-vs-underwater classification from the authoritative nearest quart!
                    if ((qs.flags & BEDROCK_SAMPLE_FLAG_UNDERWATER) != 0u) {
                        interpY = std::min<int32_t>(interpY, qs.seaLevel - 1);
                    } else if (interpY < qs.seaLevel) {
                        interpY = qs.seaLevel + 1;
                    }
                    dst.surfaceY = static_cast<int16_t>(interpY);
                    ++validCount;
                }
                outSamples[gz * gridDim + gx] = dst;
            }
        }
    } else {
        // stepBlocks >= 4 (DL2..DL5): every grid cell maps to a distinct quart; yield every 64 samples
        for (uint32_t gz = 0u; gz < gridDim; ++gz) {
            if (g_WorldEpoch.load(std::memory_order_acquire) != startEpoch) break;
            const int32_t wz = originBlockZ + static_cast<int32_t>(gz * stepBlocks) + halfStep;
            const int32_t qz = FloorDiv4(wz);
            for (uint32_t gx = 0u; gx < gridDim; ++gx) {
                const int32_t wx = originBlockX + static_cast<int32_t>(gx * stepBlocks) + halfStep;
                const int32_t qx = FloorDiv4(wx);
                BedrockHostTerrainSampleV1& dst = outSamples[gz * gridDim + gx];
                char bName[96]{};
                if (SampleOverworldQuartSafe(owGen, biomeSrc, qx, qz, dst, !gotFirstDiag ? bName : nullptr, sizeof(bName))) {
                    ++validCount;
                    if (!gotFirstDiag) {
                        gotFirstDiag = true;
                        firstX = wx; firstZ = wz; firstSurfY = dst.surfaceY;
                        std::snprintf(firstBiomeName, sizeof(firstBiomeName), "%s", bName);
                    }
                }
                if ((++quartEvals & 63u) == 0u) {
                    ::SwitchToThread();
                }
            }
        }
    }

    const bool logFirst = (validCount > 0u) && (g_LoggedSampleEpoch.exchange(startEpoch, std::memory_order_acq_rel) != startEpoch);
    ::ReleaseSRWLockShared(&g_GenLock);

    if (logFirst) {
        HostLogFmt("INFO", "[HostWorldGen] SampleGrid OK: first=(%d,%d) surfY=%d biome=\"%s\" valid=%u/%u (step=%u quarts=%u)",
                   firstX, firstZ, static_cast<int>(firstSurfY),
                   firstBiomeName[0] ? firstBiomeName : "<unnamed>",
                   validCount, gridDim * gridDim, stepBlocks, quartEvals);
    }
    return (validCount > 0u) ? 1 : 0;
}

void* TryExtractChunkSourceFromDimSafe(void* dimPtr) noexcept {
    if (dimPtr == nullptr || !IsReadableUserMemory(dimPtr, g_Off.dimChunkSource + 8u, 7u)) return nullptr;
    __try {
        ++g_HostSehProbeDepth;
        void* cs = *reinterpret_cast<void* const*>(static_cast<const uint8_t*>(dimPtr) + g_Off.dimChunkSource);
        void* validated = nullptr;
        if (IsReadableUserMemory(cs, 16u, 7u)) {
            void* const* vtbl = *reinterpret_cast<void* const* const*>(cs);
            const uintptr_t vtAddr = reinterpret_cast<uintptr_t>(vtbl);
            if (vtbl != nullptr && (vtAddr & 7u) == 0u &&
                (g_Off.moduleBase == 0u || (vtAddr >= g_Off.moduleBase && (vtAddr - g_Off.moduleBase) < 0x20000000ull)) &&
                IsReadableUserMemory(vtbl, static_cast<size_t>(g_Off.csGetExistingChunkVidx + 1u) * 8u, 7u) &&
                vtbl[g_Off.csGetExistingChunkVidx] != nullptr) {
                validated = cs;
            }
        }
        --g_HostSehProbeDepth;
        return validated;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
        return nullptr;
    }
}

void Api_NotifyActiveDimension(void* dimPtr, void* levelPtr, int32_t dimId) {
    const int32_t prevDim = g_ActiveDimId.exchange(dimId, std::memory_order_acq_rel);
    const bool wasActive  = g_WorldActive.exchange(true, std::memory_order_acq_rel);

    // Capture authoritative live client Dimension::mChunkSource synchronously while dimPtr is live on the game thread
    if (void* cs = TryExtractChunkSourceFromDimSafe(dimPtr); cs != nullptr) {
        bool changed = false;
        ::AcquireSRWLockExclusive(&g_ChunkSrcLock);
        if (g_ActiveDimChunkSource != cs || g_ActiveChunkSrcDimId != dimId) {
            g_ActiveDimChunkSource = cs;
            g_ActiveChunkSrcDimId  = dimId;
            changed = true;
        }
        ::ReleaseSRWLockExclusive(&g_ChunkSrcLock);
        if (changed) {
            HostLogFmt("INFO", "[HostChunk] Captured live Dimension::mChunkSource=%p (dim=%d)", cs, dimId);
        }
    } else if (prevDim != -1 && prevDim != dimId) {
        ::AcquireSRWLockExclusive(&g_ChunkSrcLock);
        g_ActiveDimChunkSource = nullptr;
        g_ActiveChunkSrcDimId  = -1;
        ::ReleaseSRWLockExclusive(&g_ChunkSrcLock);
    }

    bool needExtract = (!wasActive || (prevDim != -1 && prevDim != dimId));
    {
        std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
        if (!g_HasCachedMeta || g_CachedMeta.levelName[0] == '\0') needExtract = true;
    }

    if (needExtract && levelPtr != nullptr) {
        bool hasOwGen = false;
        ::AcquireSRWLockShared(&g_GenLock);
        hasOwGen = (g_OwGenPtr != nullptr);
        ::ReleaseSRWLockShared(&g_GenLock);

        BedrockHostWorldMetaV1 meta{};
        if (TryExtractLevelMetadataSync(levelPtr, dimId, hasOwGen, meta)) {
            std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
            // Preserve local server seed/sampler if already captured from server Dimension
            if (g_HasCachedMeta && g_CachedMeta.isLocalServer != 0u) {
                if (meta.randomSeed == 0ll) meta.randomSeed = g_CachedMeta.randomSeed;
                meta.hasGeneratorSampler |= g_CachedMeta.hasGeneratorSampler;
                meta.isLocalServer = 1u;
            }
            g_CachedMeta    = meta;
            g_HasCachedMeta = true;
            HostLogFmt("INFO", "[HostWorld] Active world=\"%s\" seed=%lld gen=%d dim=%d samplerMask=0x%X localSrv=%u",
                       meta.levelName, static_cast<long long>(meta.randomSeed), meta.generatorType,
                       meta.dimensionId, meta.hasGeneratorSampler, meta.isLocalServer);
        }
    }
    if (!wasActive || (prevDim != -1 && prevDim != dimId)) {
        g_WorldEpoch.fetch_add(1ull, std::memory_order_acq_rel);
    }
}

void Api_NotifyWorldReset(int32_t newDimId) {
    ::AcquireSRWLockExclusive(&g_ChunkSrcLock);
    g_ActiveDimChunkSource = nullptr;
    g_ActiveChunkSrcDimId  = -1;
    ::ReleaseSRWLockExclusive(&g_ChunkSrcLock);

    g_ActiveDimId.store(newDimId, std::memory_order_release);
    if (newDimId < 0) {
        g_WorldActive.store(false, std::memory_order_release);
        std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
        g_HasCachedMeta = false;
        g_CachedMeta    = {};
    }
    g_WorldEpoch.fetch_add(1ull, std::memory_order_acq_rel);
}

void Api_LogMessage(const char* modTag, const char* level, const char* message) {
    WriteUnifiedLog(modTag, level, message);
}

void Api_BeginSehProbe(void) {
    ++g_HostSehProbeDepth;
}

void Api_EndSehProbe(void) {
    if (g_HostSehProbeDepth > 0) --g_HostSehProbeDepth;
}

// ============================================================================
// Multi-Dimension Lock-Free 3D Density Engine (BedrockHostApiV2)
// ============================================================================

struct BlockVolumeRaw {
    const void** blocks; // +0x00: flat array of (W * H * D) const Block*
    size_t       count;  // +0x08
    uint32_t     width;  // +0x10: 16
    uint32_t     height; // +0x14: 384 (OW) / 128 (Nether, End)
    uint32_t     depth;  // +0x18: 16
};

struct ChunkPosRaw {
    int32_t x;
    int32_t z;
};

enum class RawBlockKind : uint8_t {
    Air   = 0u,
    Solid = 1u,
    Water = 2u,
    Lava  = 3u,
};

inline int32_t FloorDiv16(int32_t v) noexcept {
    return (v >= 0) ? (v >> 4) : -(((-v) + 15) >> 4);
}

const void* GetMojangAirBlockPtrSafe() noexcept {
    if (g_Off.rvaAirBlockTypeGlobal == 0u) return nullptr;
    __try {
        ++g_HostSehProbeDepth;
        const auto* slot = reinterpret_cast<const void* const*>(g_Off.moduleBase + g_Off.rvaAirBlockTypeGlobal);
        const void* airPtr = nullptr;
        if (IsReadableUserMemory(slot, 8u)) {
            const void* btHolder = *slot;
            if (IsReadableUserMemory(btHolder, 8u)) {
                const void* bt = *reinterpret_cast<const void* const*>(btHolder);
                if (IsReadableUserMemory(bt, 0x248u)) {
                    airPtr = *reinterpret_cast<const void* const*>(static_cast<const uint8_t*>(bt) + 0x240u);
                }
            }
        }
        --g_HostSehProbeDepth;
        return airPtr;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
        return nullptr;
    }
}

RawBlockKind ClassifyRawBlockPtrFast(const void* blkPtr, const void* airPtr) noexcept {
    if (blkPtr == nullptr || blkPtr == airPtr) return RawBlockKind::Air;

    struct CacheEntry { const void* ptr; RawBlockKind kind; };
    thread_local CacheEntry tlsCache[16]{};
    thread_local uint32_t   tlsCount = 0u;
    for (uint32_t i = 0u; i < tlsCount; ++i) {
        if (tlsCache[i].ptr == blkPtr) return tlsCache[i].kind;
    }

    RawBlockKind kind = RawBlockKind::Solid;
    __try {
        ++g_HostSehProbeDepth;
        if (IsReadableUserMemory(blkPtr, g_Off.blockTypeOffset + 8u)) {
            const void* bt = *reinterpret_cast<const void* const*>(
                static_cast<const uint8_t*>(blkPtr) + g_Off.blockTypeOffset);
            if (IsReadableUserMemory(bt, g_Off.blockTypeNameInfoOffset + g_Off.blockNameStrOffset + 32u)) {
                char nameBuf[64]{};
                const uint8_t* strPtr = static_cast<const uint8_t*>(bt) + g_Off.blockTypeNameInfoOffset + g_Off.blockNameStrOffset;
                if (TryReadStdStringSafe(strPtr, nameBuf, sizeof(nameBuf))) {
                    std::string_view sv(nameBuf);
                    if (sv.size() > 10u && sv.substr(0u, 10u) == "minecraft:") sv.remove_prefix(10u);
                    if (sv == "air" || sv == "cave_air" || sv == "void_air") {
                        kind = RawBlockKind::Air;
                    } else if (sv == "water" || sv == "flowing_water") {
                        kind = RawBlockKind::Water;
                    } else if (sv == "lava" || sv == "flowing_lava") {
                        kind = RawBlockKind::Lava;
                    }
                }
            }
        }
        --g_HostSehProbeDepth;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
    }

    if (tlsCount < 16u) {
        tlsCache[tlsCount++] = { blkPtr, kind };
    }
    return kind;
}

bool InvokePrepareHeightsChunkSafe(
    const void*               genPtr,
    int32_t                   cx,
    int32_t                   cz,
    uint32_t                  volHeight,
    const void*               airPtr,
    std::vector<const void*>& tlsBuf
) noexcept {
    if (genPtr == nullptr || volHeight == 0u || volHeight > 512u) return false;
    const size_t total = static_cast<size_t>(16u) * static_cast<size_t>(volHeight) * static_cast<size_t>(16u);
    if (tlsBuf.size() < total) tlsBuf.resize(total);
    std::fill_n(tlsBuf.data(), total, airPtr);

    BlockVolumeRaw box{ tlsBuf.data(), total, 16u, volHeight, 16u };
    const ChunkPosRaw cp{ cx, cz };

    __try {
        ++g_HostSehProbeDepth;
        void* const* vtbl = *reinterpret_cast<void* const* const*>(genPtr);
        bool ok = false;
        if (IsReadableUserMemory(vtbl, (g_Off.wgPrepareHeightsVidx + 1u) * 8u, 7u)) {
            using FnPrepareHeights = void (__fastcall*)(const void*, BlockVolumeRaw*, const ChunkPosRaw*, void*, uint8_t);
            auto fn = reinterpret_cast<FnPrepareHeights>(vtbl[g_Off.wgPrepareHeightsVidx]);
            if (fn != nullptr) {
                fn(genPtr, &box, &cp, nullptr, 0u);
                ok = true;
            }
        }
        --g_HostSehProbeDepth;
        return ok;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
        return false;
    }
}

bool InvokeEndGetHeightsSafe(const void* endGen, int32_t cx, int32_t cz, float outHeights[297]) noexcept {
    if (endGen == nullptr || g_Off.rvaEndGenGetHeights == 0u) return false;
    const ChunkPosRaw cp{ cx, cz };
    __try {
        ++g_HostSehProbeDepth;
        using FnGetHeights = void (__fastcall*)(const void*, float*, const ChunkPosRaw*);
        auto fn = reinterpret_cast<FnGetHeights>(g_Off.moduleBase + g_Off.rvaEndGenGetHeights);
        fn(endGen, outHeights, &cp);
        --g_HostSehProbeDepth;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
        return false;
    }
}

void QueryOverworldBiomeAtQuartSafe(
    const void* biomeSrc,
    int32_t     qx,
    int32_t     qz,
    int32_t     evalY,
    uint16_t&   outBiomeId,
    char*       outName,
    size_t      outNameCap
) noexcept {
    outBiomeId = 1u;
    if (outName && outNameCap > 0u) outName[0] = '\0';
    if (biomeSrc == nullptr) return;

    __try {
        ++g_HostSehProbeDepth;
        if (g_Off.rvaSampleTargetPoint != 0u && g_Off.rvaRTreeSearch != 0u &&
            IsReadableUserMemory(biomeSrc, g_Off.biomeSrcRTreeValid + 1u)) {
            const auto* bsBytes = static_cast<const uint8_t*>(biomeSrc);
            const void* climatePtr = *reinterpret_cast<const void* const*>(bsBytes + g_Off.biomeSrcClimatePtr);
            if (IsReadableUserMemory(climatePtr, 0x390u)) {
                using FnSampleTargetPt = TargetPointRaw* (__fastcall*)(const void*, TargetPointRaw*, const BlockPosRaw*);
                using FnRTreeSearch    = void (__fastcall*)(const void*, const int64_t*, RTreeSearchStateRaw*);
                auto fnSample = reinterpret_cast<FnSampleTargetPt>(g_Off.moduleBase + g_Off.rvaSampleTargetPoint);
                auto fnSearch = reinterpret_cast<FnRTreeSearch>(g_Off.moduleBase + g_Off.rvaRTreeSearch);

                const BlockPosRaw pos{ qx * 4 + 2, evalY, qz * 4 + 2 };
                TargetPointRaw pt{};
                fnSample(climatePtr, &pt, &pos);

                if (bsBytes[g_Off.biomeSrcRTreeValid] == 1u) {
                    const void* rtreeRoot = bsBytes + g_Off.biomeSrcRTreeRoot;
                    const void* bestNode  = nullptr;
                    if (bsBytes[g_Off.biomeSrcRTreeIsLeaf] != 0u) {
                        bestNode = rtreeRoot;
                    } else {
                        RTreeSearchStateRaw st{ nullptr, 0x7FFFFFFFFFFFFFFFLL };
                        fnSearch(rtreeRoot, &pt.v[6], &st);
                        bestNode = st.bestNode;
                    }
                    if (IsReadableUserMemory(bestNode, g_Off.rtreeNodeBiomePtr + 8u)) {
                        const void* biome = *reinterpret_cast<const void* const*>(
                            static_cast<const uint8_t*>(bestNode) + g_Off.rtreeNodeBiomePtr);
                        if (IsReadableUserMemory(biome, g_Off.biomeNameOffset + 32u)) {
                            const auto* bb = static_cast<const uint8_t*>(biome);
                            outBiomeId = *reinterpret_cast<const uint16_t*>(bb + g_Off.biomeIdOffset);
                            if (outName && outNameCap > 0u) {
                                if (!TryReadStdStringSafe(bb + g_Off.biomeNameOffset, outName, outNameCap)) {
                                    TryReadStdStringSafe(bb + g_Off.biomeNameOffset + 8u, outName, outNameCap);
                                }
                            }
                        }
                    }
                }
            }
        }
        --g_HostSehProbeDepth;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
    }
}

void QueryGenericBiomeSafe(
    const void* biomeSrc,
    int32_t     wx,
    int32_t     wy,
    int32_t     wz,
    uint16_t&   outBiomeId,
    char*       outName,
    size_t      outNameCap
) noexcept {
    outBiomeId = 8u;
    if (outName && outNameCap > 0u) outName[0] = '\0';
    if (biomeSrc == nullptr) return;
    __try {
        ++g_HostSehProbeDepth;
        void* const* vtbl = *reinterpret_cast<void* const* const*>(biomeSrc);
        if (IsReadableUserMemory(vtbl, (g_Off.biomeSourceGetBiomeVidx + 1u) * 8u, 7u)) {
            using FnGetBiome = const void* (__fastcall*)(const void*, const GetBiomeOptionsRaw*);
            auto fn = reinterpret_cast<FnGetBiome>(vtbl[g_Off.biomeSourceGetBiomeVidx]);
            if (fn != nullptr) {
                GetBiomeOptionsRaw opts{};
                opts.x = wx; opts.y = wy; opts.z = wz;
                const void* biome = fn(biomeSrc, &opts);
                if (IsReadableUserMemory(biome, g_Off.biomeNameOffset + 32u)) {
                    const auto* bb = static_cast<const uint8_t*>(biome);
                    outBiomeId = *reinterpret_cast<const uint16_t*>(bb + g_Off.biomeIdOffset);
                    if (outName && outNameCap > 0u) {
                        if (!TryReadStdStringSafe(bb + g_Off.biomeNameOffset, outName, outNameCap)) {
                            TryReadStdStringSafe(bb + g_Off.biomeNameOffset + 8u, outName, outNameCap);
                        }
                    }
                }
            }
        }
        --g_HostSehProbeDepth;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
    }
}

const char* CanonicalBiomeNameById(uint16_t biomeId) noexcept {
    switch (biomeId) {
    case 0u: case 24u: case 42u: case 43u: return "ocean";
    case 44u: case 47u: return "warm_ocean";
    case 45u: case 48u: return "lukewarm_ocean";
    case 46u: case 49u: return "cold_ocean";
    case 10u: case 50u: return "frozen_ocean";
    case 1u: case 129u: return "plains";
    case 2u: case 17u: case 130u: return "desert";
    case 3u: case 34u: case 131u: case 162u: return "extreme_hills";
    case 4u: case 18u: return "forest";
    case 132u: return "flower_forest";
    case 5u: case 19u: case 133u: return "taiga";
    case 30u: case 31u: case 158u: return "cold_taiga";
    case 32u: case 33u: case 160u: case 161u: return "mega_taiga";
    case 6u: case 134u: return "swampland";
    case 7u: return "river";
    case 11u: return "frozen_river";
    case 12u: case 13u: case 140u: return "ice_plains";
    case 14u: case 15u: return "mushroom_island";
    case 16u: return "beach";
    case 25u: return "stone_beach";
    case 26u: return "cold_beach";
    case 21u: case 22u: case 23u: case 149u: case 151u: case 168u: case 169u: return "jungle";
    case 27u: case 28u: case 155u: case 156u: return "birch_forest";
    case 29u: case 157u: return "roofed_forest";
    case 35u: case 36u: case 163u: case 164u: return "savanna";
    case 37u: case 38u: case 39u: case 165u: case 166u: case 167u: return "mesa";
    case 8u: return "hell";
    case 9u: return "the_end";
    case 178u: return "crimson_forest";
    case 179u: return "warped_forest";
    case 180u: return "soulsand_valley";
    case 181u: return "basalt_deltas";
    case 182u: return "meadow";
    case 183u: return "grove";
    case 184u: return "snowy_slopes";
    case 185u: return "jagged_peaks";
    case 186u: return "frozen_peaks";
    case 187u: return "stony_peaks";
    case 191u: return "mangrove_swamp";
    case 192u: return "cherry_grove";
    case 193u: return "pale_garden";
    default: return "";
    }
}

void ResolveOverworldSurfaceVisual(
    const BlockVisualRegistry& reg,
    uint16_t                   biomeId,
    std::string_view           biomeName,
    int16_t                    surfY,
    int16_t                    seaLevel,
    bool                       steepCliff,
    uint32_t&                  outTopRgb,
    uint32_t&                  outSideRgb,
    uint8_t&                   outSpanFlags
) noexcept {
    auto has = [&](std::string_view sub) noexcept { return biomeName.find(sub) != std::string_view::npos; };
    outSpanFlags = BEDROCK_SPAN_FLAG_SOLID;

    const uint32_t stoneRgb = reg.ResolveBlockTopRgb("stone", 0x7D7E80u);
    const uint32_t dirtRgb  = reg.ResolveBlockTopRgb("dirt", 0x866043u);

    if (steepCliff && surfY > seaLevel + 2) {
        if (has("badlands") || has("mesa")) {
            static constexpr uint32_t kMesaBands[6] = { 0x9E5238u, 0xB8622Eu, 0xD2A96Eu, 0x8C3D2Bu, 0xC89558u, 0x723C2Eu };
            outTopRgb  = kMesaBands[static_cast<uint32_t>(surfY + 64) % 6u];
            outSideRgb = outTopRgb;
            return;
        }
        outTopRgb  = stoneRgb;
        outSideRgb = stoneRgb;
        return;
    }

    if (has("stone_beach") || has("stony") || has("windswept_gravelly") ||
        (surfY >= 120 && (has("windswept") || has("extreme_hills")))) {
        outTopRgb  = stoneRgb;
        outSideRgb = stoneRgb;
        return;
    }
    if (has("snow") || has("frozen") || has("ice") || has("cold_taiga") || has("cold_beach") ||
        has("jagged_peaks") || has("grove") ||
        (surfY >= 145 && (has("peaks") || has("slopes") || has("mountain")))) {
        outTopRgb  = has("ice_spikes") ? reg.ResolveBlockTopRgb("packed_ice", 0x8DB4FAu) : reg.ResolveBlockTopRgb("snow", 0xEFF5F9u);
        outSideRgb = (surfY >= 130) ? stoneRgb : dirtRgb;
        return;
    }
    if (has("desert") || has("beach")) {
        outTopRgb  = reg.ResolveBlockTopRgb("sand", 0xDBD3A0u);
        outSideRgb = reg.ResolveBlockSideRgb("sandstone", 0xD2C490u);
        return;
    }
    if (has("badlands") || has("mesa")) {
        if (surfY > 82) {
            static constexpr uint32_t kMesaBands[6] = { 0x9E5238u, 0xB8622Eu, 0xD2A96Eu, 0x8C3D2Bu, 0xC89558u, 0x723C2Eu };
            outTopRgb  = kMesaBands[static_cast<uint32_t>(surfY + 64) % 6u];
            outSideRgb = outTopRgb;
        } else {
            outTopRgb  = reg.ResolveBlockTopRgb("red_sand", 0xBE662Au);
            outSideRgb = reg.ResolveBlockSideRgb("red_sandstone", 0xB25A22u);
        }
        return;
    }
    if (has("mushroom")) {
        outTopRgb  = reg.ResolveBlockTopRgb("mycelium", 0x6F6265u);
        outSideRgb = dirtRgb;
        return;
    }
    if (has("mangrove")) {
        outTopRgb  = reg.ResolveBlockTopRgb("mud", 0x423E42u);
        outSideRgb = outTopRgb;
        return;
    }
    if (has("mega_taiga") || has("redwood") || has("old_growth_pine") || has("old_growth_spruce")) {
        outTopRgb  = reg.ResolveBlockTopRgb("podzol", 0x74562Eu);
        outSideRgb = dirtRgb;
        return;
    }

    // Active-pack biome grass colormap * grass_top grayscale texture luminance (~0.78) + grass_side dirt face!
    BedrockHostBiomeVisualV2 bv{};
    uint8_t dummyCls = 0u;
    uint32_t fallbackGrass = 0x91BD59u;
    ClassifyBiomeSurface(biomeName, std::max<int16_t>(surfY, seaLevel + 1), seaLevel, dummyCls, fallbackGrass);
    const uint32_t rawGrass = (reg.QueryBiomeVisualById(biomeId, bv) && bv.grassRgb24 != 0u) ? bv.grassRgb24 : fallbackGrass;
    BedrockHostBlockVisualV2 gBlock{};
    uint32_t texLuma255 = 199u; // ~0.78 vanilla grass_top grayscale average
    if (reg.QueryBlockVisualByName("grass", gBlock) && gBlock.valid != 0u && gBlock.topRgb24 != 0u) {
        if (gBlock.tintMode == 0u) {
            outTopRgb    = gBlock.topRgb24;
            outSideRgb   = (gBlock.sideRgb24 != 0u) ? gBlock.sideRgb24 : dirtRgb;
            outSpanFlags = static_cast<uint8_t>(BEDROCK_SPAN_FLAG_SOLID | BEDROCK_SPAN_FLAG_GRASS_SIDE);
            return;
        }
        const uint32_t gr = (gBlock.topRgb24 >> 16u) & 0xFFu;
        const uint32_t gg = (gBlock.topRgb24 >> 8u)  & 0xFFu;
        const uint32_t gb =  gBlock.topRgb24         & 0xFFu;
        texLuma255 = std::clamp<uint32_t>((gr + gg + gb) / 3u, 140u, 224u);
    }
    const uint32_t rr = (((rawGrass >> 16u) & 0xFFu) * texLuma255) / 255u;
    const uint32_t rg = (((rawGrass >> 8u)  & 0xFFu) * texLuma255) / 255u;
    const uint32_t rb = (( rawGrass         & 0xFFu) * texLuma255) / 255u;
    outTopRgb  = (rr << 16u) | (rg << 8u) | rb;
    outSideRgb = reg.ResolveBlockSideRgb("grass", dirtRgb);
    outSpanFlags = static_cast<uint8_t>(BEDROCK_SPAN_FLAG_SOLID | BEDROCK_SPAN_FLAG_GRASS_SIDE);
}

int32_t SampleOverworldGridV2Locked(
    const void*          owGen,
    const void*          biomeSrc,
    int32_t              originBlockX,
    int32_t              originBlockZ,
    uint32_t             stepBlocks,
    uint32_t             gridDim,
    uint32_t             qualityFlags,
    uint64_t             startEpoch,
    BedrockHostColumnV2* outCols
) noexcept {
    const auto& reg = BlockVisualRegistry::Instance();
    constexpr int16_t kSeaLevel = 62;
    const int32_t halfStep = static_cast<int32_t>(stepBlocks / 2u);
    const size_t totalCols = static_cast<size_t>(gridDim) * static_cast<size_t>(gridDim);

    // Count unique chunks needed if EXACT_3D is requested (always exact 3D for legacy OverworldGenerator2d)
    std::vector<std::pair<int32_t, int32_t>> uniqueChunks;
    const bool wantExact3d = (!g_OwIsMultinoise) || (qualityFlags == BEDROCK_SAMPLE_QUALITY_EXACT_3D) || (stepBlocks == 1u);
    if (wantExact3d && owGen != nullptr) {
        uniqueChunks.reserve(64u);
        for (uint32_t gz = 0u; gz < gridDim && uniqueChunks.size() <= 65u; ++gz) {
            const int32_t cz = FloorDiv16(originBlockZ + static_cast<int32_t>(gz * stepBlocks) + halfStep);
            for (uint32_t gx = 0u; gx < gridDim && uniqueChunks.size() <= 65u; ++gx) {
                const int32_t cx = FloorDiv16(originBlockX + static_cast<int32_t>(gx * stepBlocks) + halfStep);
                bool found = false;
                for (const auto& c : uniqueChunks) {
                    if (c.first == cx && c.second == cz) { found = true; break; }
                }
                if (!found) uniqueChunks.emplace_back(cx, cz);
            }
        }
    }

    const void* airPtr = GetMojangAirBlockPtrSafe();
    const bool useExact3d = wantExact3d && !uniqueChunks.empty() && uniqueChunks.size() <= 64u && (airPtr != nullptr);

    if (useExact3d) {
        thread_local std::vector<const void*> tlsVol;
        std::vector<int16_t> topSolidY(totalCols, -64);

        // 1. Pre-query unique biome quarts once (lock-free ClimateParameters + BiomeRTree)
        struct QuartBiome { uint16_t id = 1u; char name[48]{}; };
        std::unordered_map<uint64_t, QuartBiome> qBiomes;
        qBiomes.reserve(256u);
        auto getBiomeFor = [&](int32_t wx, int32_t evalY, int32_t wz) -> const QuartBiome& {
            const int32_t qx = FloorDiv4(wx);
            const int32_t qz = FloorDiv4(wz);
            const uint64_t key = (static_cast<uint64_t>(static_cast<uint32_t>(qx)) << 32u) |
                                 static_cast<uint64_t>(static_cast<uint32_t>(qz));
            auto it = qBiomes.find(key);
            if (it != qBiomes.end()) return it->second;
            QuartBiome qb{};
            QueryOverworldBiomeAtQuartSafe(biomeSrc, qx, qz, evalY, qb.id, qb.name, sizeof(qb.name));
            if (qb.name[0] == '\0') {
                std::snprintf(qb.name, sizeof(qb.name), "%s", CanonicalBiomeNameById(qb.id));
            }
            return qBiomes.emplace(key, qb).first->second;
        };

        // 2. Run real Mojang prepareHeights once per unique chunk and extract multi-span columns!
        constexpr uint32_t kOwHeight = 384u;
        constexpr int32_t  kOwMinY   = -64;
        uint32_t validCols = 0u;
        for (size_t ci = 0u; ci < uniqueChunks.size(); ++ci) {
            if (g_WorldEpoch.load(std::memory_order_acquire) != startEpoch) break;
            const int32_t cx = uniqueChunks[ci].first;
            const int32_t cz = uniqueChunks[ci].second;
            if (!InvokePrepareHeightsChunkSafe(owGen, cx, cz, kOwHeight, airPtr, tlsVol)) continue;

            for (uint32_t gz = 0u; gz < gridDim; ++gz) {
                const int32_t wz = originBlockZ + static_cast<int32_t>(gz * stepBlocks) + halfStep;
                if (FloorDiv16(wz) != cz) continue;
                const uint32_t lz = static_cast<uint32_t>(wz - (cz << 4));
                for (uint32_t gx = 0u; gx < gridDim; ++gx) {
                    const int32_t wx = originBlockX + static_cast<int32_t>(gx * stepBlocks) + halfStep;
                    if (FloorDiv16(wx) != cx) continue;
                    const uint32_t lx = static_cast<uint32_t>(wx - (cx << 4));
                    const size_t colBase = (static_cast<size_t>(lx) * 16u + lz) * kOwHeight;

                    // Scan top-down to find water surface & up to 3 solid spans (captures overhangs & arches!)
                    int32_t waterTop = -999, waterBot = -999;
                    int32_t lavaTop  = -999, lavaBot  = -999;
                    struct SolidRun { int16_t bot; int16_t top; };
                    SolidRun runs[4]{};
                    uint32_t runCount = 0u;

                    bool inSolid = false;
                    int32_t curTop = -999;
                    int32_t airGap = 0;
                    for (int32_t y = static_cast<int32_t>(kOwHeight) - 1; y >= 0; --y) {
                        const RawBlockKind k = ClassifyRawBlockPtrFast(tlsVol[colBase + static_cast<size_t>(y)], airPtr);
                        const int32_t wy = y + kOwMinY;
                        if (k == RawBlockKind::Water) {
                            if (waterTop == -999) waterTop = wy;
                            waterBot = wy;
                            if (inSolid) {
                                if (runCount < 4u) runs[runCount++] = { static_cast<int16_t>(wy + 1), static_cast<int16_t>(curTop) };
                                inSolid = false;
                            }
                            airGap = 0;
                        } else if (k == RawBlockKind::Lava) {
                            if (lavaTop == -999 && runCount == 0u) lavaTop = wy;
                            if (lavaTop != -999) lavaBot = wy;
                            if (inSolid) {
                                if (runCount < 4u) runs[runCount++] = { static_cast<int16_t>(wy + 1), static_cast<int16_t>(curTop) };
                                inSolid = false;
                            }
                            airGap = 0;
                        } else if (k == RawBlockKind::Solid) {
                            if (!inSolid) {
                                // Merge tiny < 4 block cave slits into continuous terrain; preserve real overhangs >= 4 blocks!
                                if (runCount > 0u && airGap < 4) {
                                    inSolid = true;
                                    curTop = runs[--runCount].top;
                                } else {
                                    inSolid = true;
                                    curTop = wy;
                                }
                            }
                            airGap = 0;
                        } else {
                            if (inSolid) {
                                if (runCount < 4u) runs[runCount++] = { static_cast<int16_t>(wy + 1), static_cast<int16_t>(curTop) };
                                inSolid = false;
                            }
                            ++airGap;
                        }
                    }
                    if (inSolid && runCount < 4u) {
                        runs[runCount++] = { static_cast<int16_t>(kOwMinY), static_cast<int16_t>(curTop) };
                    }

                    BedrockHostColumnV2& col = outCols[gz * gridDim + gx];
                    col = {};
                    const int16_t highestY = (runCount > 0u) ? runs[0].top : static_cast<int16_t>(kSeaLevel);
                    topSolidY[gz * gridDim + gx] = highestY;

                    const QuartBiome& qb = getBiomeFor(wx, std::max<int32_t>(highestY, kSeaLevel), wz);
                    col.biomeId  = qb.id;
                    col.treeKind = (waterTop > highestY) ? 0u : ClassifyBiomeTreeKind(qb.name, highestY, kSeaLevel);

                    // Emit spans bottom-to-top (matches LodSection convention!)
                    const uint32_t maxSolid = (waterTop > highestY || lavaTop > highestY) ? 3u : 4u;
                    const uint32_t keepRuns = std::min(runCount, maxSolid);
                    for (uint32_t ri = keepRuns; ri > 0u; --ri) {
                        const SolidRun& sr = runs[ri - 1u];
                        BedrockHostSpanV2 sp{};
                        sp.yBottom = sr.bot;
                        sp.yTop    = sr.top;
                        sp.biomeId = qb.id;
                        if (ri == 1u && waterTop <= sr.top) {
                            // Exposed topmost terrain surface (colored after slope pass below)
                            ResolveOverworldSurfaceVisual(reg, qb.id, qb.name, sr.top, kSeaLevel, false, sp.topRgb24, sp.sideRgb24, sp.flags);
                        } else if (ri == 1u && waterTop > sr.top) {
                            // Underwater seabed
                            sp.topRgb24  = reg.ResolveBlockTopRgb("sand", 0x9E9676u);
                            sp.sideRgb24 = reg.ResolveBlockTopRgb("stone", 0x7D7E80u);
                            sp.flags     = BEDROCK_SPAN_FLAG_SOLID;
                        } else {
                            // Lower overhang / bedrock foundation
                            sp.topRgb24  = reg.ResolveBlockTopRgb("stone", 0x7D7E80u);
                            sp.sideRgb24 = sp.topRgb24;
                            sp.flags     = BEDROCK_SPAN_FLAG_SOLID;
                        }
                        if (col.spanCount < BEDROCK_HOST_MAX_SPANS) col.spans[col.spanCount++] = sp;
                    }
                    if (waterTop > highestY && col.spanCount < BEDROCK_HOST_MAX_SPANS) {
                        BedrockHostSpanV2 wsp{};
                        wsp.yBottom = static_cast<int16_t>(std::max<int32_t>(waterBot, highestY + 1));
                        wsp.yTop    = static_cast<int16_t>(waterTop);
                        wsp.biomeId = qb.id;
                        const bool frozen = (std::string_view(qb.name).find("frozen") != std::string_view::npos);
                        if (frozen) {
                            wsp.topRgb24  = reg.ResolveBlockTopRgb("ice", 0x9AD0F5u);
                            wsp.sideRgb24 = wsp.topRgb24;
                            wsp.flags     = BEDROCK_SPAN_FLAG_SOLID;
                        } else {
                            BedrockHostBiomeVisualV2 bv{};
                            wsp.topRgb24  = reg.QueryBiomeVisualById(qb.id, bv) ? bv.waterRgb24 : 0x2B5EA8u;
                            wsp.sideRgb24 = wsp.topRgb24;
                            wsp.flags     = BEDROCK_SPAN_FLAG_WATER;
                        }
                        col.spans[col.spanCount++] = wsp;
                    } else if (lavaTop > highestY && col.spanCount < BEDROCK_HOST_MAX_SPANS) {
                        BedrockHostSpanV2 lsp{};
                        lsp.yBottom     = static_cast<int16_t>(std::max<int32_t>(lavaBot, highestY + 1));
                        lsp.yTop        = static_cast<int16_t>(lavaTop);
                        lsp.biomeId     = qb.id;
                        lsp.topRgb24    = reg.ResolveBlockTopRgb("lava", 0xF4701Cu);
                        lsp.sideRgb24   = lsp.topRgb24;
                        lsp.flags       = static_cast<uint8_t>(BEDROCK_SPAN_FLAG_SOLID | BEDROCK_SPAN_FLAG_EMISSIVE | BEDROCK_SPAN_FLAG_LAVA);
                        lsp.blockLight4 = 15u;
                        col.spans[col.spanCount++] = lsp;
                    }
                    if (col.spanCount > 0u) ++validCols;
                }
            }
            ::SwitchToThread();
        }

        // 3. Slope-aware cliff stone / Badlands strata pass (pure O(N) neighbor gradient)
        const float invStep = 1.0f / static_cast<float>(std::max(stepBlocks, 1u));
        for (uint32_t gz = 0u; gz < gridDim; ++gz) {
            for (uint32_t gx = 0u; gx < gridDim; ++gx) {
                BedrockHostColumnV2& col = outCols[gz * gridDim + gx];
                if (col.spanCount == 0u) continue;
                BedrockHostSpanV2& topSp = col.spans[col.spanCount - 1u];
                if ((topSp.flags & (BEDROCK_SPAN_FLAG_WATER | BEDROCK_SPAN_FLAG_LAVA)) != 0u) continue;
                const int32_t hC = topSolidY[gz * gridDim + gx];
                const int32_t hL = (gx > 0u) ? topSolidY[gz * gridDim + (gx - 1u)] : hC;
                const int32_t hR = (gx + 1u < gridDim) ? topSolidY[gz * gridDim + (gx + 1u)] : hC;
                const int32_t hD = (gz > 0u) ? topSolidY[(gz - 1u) * gridDim + gx] : hC;
                const int32_t hU = (gz + 1u < gridDim) ? topSolidY[(gz + 1u) * gridDim + gx] : hC;
                const float maxDelta = static_cast<float>(std::max({ std::abs(hR - hC), std::abs(hL - hC), std::abs(hU - hC), std::abs(hD - hC) })) * invStep;
                if (maxDelta >= 2.2f) {
                    const char* bn = CanonicalBiomeNameById(col.biomeId);
                    ResolveOverworldSurfaceVisual(reg, col.biomeId, bn, topSp.yTop, kSeaLevel, true, topSp.topRgb24, topSp.sideRgb24, topSp.flags);
                    col.treeKind = 0u; // No trees on sheer vertical cliff faces
                }
            }
        }

        if (validCols > 0u) {
            if (g_LoggedSampleV2Epoch[0].exchange(startEpoch, std::memory_order_acq_rel) != startEpoch) {
                const auto& c0 = outCols[0];
                const int y0 = (c0.spanCount > 0u) ? c0.spans[c0.spanCount - 1u].yTop : 0;
                HostLogFmt("INFO", "[HostWorldGenV2] Overworld 3D EXACT OK: chunks=%zu valid=%u/%zu firstY=%d spans=%u biomeId=%u",
                           uniqueChunks.size(), validCols, totalCols, y0, c0.spanCount, c0.biomeId);
            }
            return 1;
        }
    }

    // Fallback: fast quart-deduplicated ClimateParameters + pack-resolved surface visuals
    std::vector<BedrockHostTerrainSampleV1> v1(totalCols);
    uint32_t validCols = 0u;
    for (uint32_t gz = 0u; gz < gridDim; ++gz) {
        if (g_WorldEpoch.load(std::memory_order_acquire) != startEpoch) break;
        const int32_t wz = originBlockZ + static_cast<int32_t>(gz * stepBlocks) + halfStep;
        const int32_t qz = FloorDiv4(wz);
        for (uint32_t gx = 0u; gx < gridDim; ++gx) {
            const int32_t wx = originBlockX + static_cast<int32_t>(gx * stepBlocks) + halfStep;
            const int32_t qx = FloorDiv4(wx);
            char bName[64]{};
            BedrockHostTerrainSampleV1 s{};
            if (!SampleOverworldQuartSafe(owGen, biomeSrc, qx, qz, s, bName, sizeof(bName))) continue;
            BedrockHostColumnV2& col = outCols[gz * gridDim + gx];
            col = {};
            col.biomeId  = s.biomeId;
            col.treeKind = (s.flags >> 4u) & 0x0Fu;
            const std::string_view bsv = bName[0] ? std::string_view(bName) : std::string_view(CanonicalBiomeNameById(s.biomeId));
            if ((s.flags & BEDROCK_SAMPLE_FLAG_UNDERWATER) != 0u) {
                BedrockHostSpanV2 bed{};
                bed.yBottom   = -64;
                bed.yTop      = std::min<int16_t>(s.surfaceY, kSeaLevel - 1);
                bed.biomeId   = s.biomeId;
                bed.topRgb24  = reg.ResolveBlockTopRgb("sand", 0x9E9676u);
                bed.sideRgb24 = reg.ResolveBlockTopRgb("stone", 0x7D7E80u);
                bed.flags     = BEDROCK_SPAN_FLAG_SOLID;
                col.spans[col.spanCount++] = bed;

                BedrockHostSpanV2 wat{};
                wat.yBottom   = static_cast<int16_t>(bed.yTop + 1);
                wat.yTop      = kSeaLevel;
                wat.biomeId   = s.biomeId;
                BedrockHostBiomeVisualV2 bv{};
                wat.topRgb24  = reg.QueryBiomeVisualById(s.biomeId, bv) ? bv.waterRgb24 : s.rgb24;
                wat.sideRgb24 = wat.topRgb24;
                wat.flags     = (s.surfaceClass == BEDROCK_SURFACE_ICE) ? BEDROCK_SPAN_FLAG_SOLID : BEDROCK_SPAN_FLAG_WATER;
                col.spans[col.spanCount++] = wat;
            } else {
                BedrockHostSpanV2 sp{};
                sp.yBottom = -64;
                sp.yTop    = s.surfaceY;
                sp.biomeId = s.biomeId;
                ResolveOverworldSurfaceVisual(reg, s.biomeId, bsv, s.surfaceY, kSeaLevel, false, sp.topRgb24, sp.sideRgb24, sp.flags);
                col.spans[col.spanCount++] = sp;
            }
            ++validCols;
        }
    }
    return (validCols > 0u) ? 1 : 0;
}

int32_t SampleNetherGridV2Locked(
    const void*          netherGen,
    const void*          biomeSrc,
    int32_t              originBlockX,
    int32_t              originBlockZ,
    uint32_t             stepBlocks,
    uint32_t             gridDim,
    uint64_t             startEpoch,
    BedrockHostColumnV2* outCols
) noexcept {
    if (netherGen == nullptr) return 0;
    const void* airPtr = GetMojangAirBlockPtrSafe();
    if (airPtr == nullptr) return 0;
    const auto& reg = BlockVisualRegistry::Instance();

    const int32_t halfStep = static_cast<int32_t>(stepBlocks / 2u);
    std::vector<std::pair<int32_t, int32_t>> uniqueChunks;
    uniqueChunks.reserve(64u);
    for (uint32_t gz = 0u; gz < gridDim && uniqueChunks.size() <= 64u; ++gz) {
        const int32_t cz = FloorDiv16(originBlockZ + static_cast<int32_t>(gz * stepBlocks) + halfStep);
        for (uint32_t gx = 0u; gx < gridDim && uniqueChunks.size() <= 64u; ++gx) {
            const int32_t cx = FloorDiv16(originBlockX + static_cast<int32_t>(gx * stepBlocks) + halfStep);
            bool found = false;
            for (const auto& c : uniqueChunks) { if (c.first == cx && c.second == cz) { found = true; break; } }
            if (!found) uniqueChunks.emplace_back(cx, cz);
        }
    }

    const uint32_t netherrackRgb = reg.ResolveBlockTopRgb("netherrack", 0x622626u);
    const uint32_t crimsonTopRgb = reg.ResolveBlockTopRgb("crimson_nylium", 0x831F23u);
    const uint32_t warpedTopRgb  = reg.ResolveBlockTopRgb("warped_nylium", 0x167E86u);
    const uint32_t soulSandRgb   = reg.ResolveBlockTopRgb("soul_sand", 0x523E32u);
    const uint32_t basaltRgb     = reg.ResolveBlockTopRgb("basalt", 0x4E4F54u);
    const uint32_t lavaRgb       = reg.ResolveBlockTopRgb("lava", 0xF4701Cu);

    std::unordered_map<uint64_t, uint16_t> qBiomes;
    auto getNetherBiome = [&](int32_t wx, int32_t wy, int32_t wz) -> uint16_t {
        const uint64_t key = (static_cast<uint64_t>(static_cast<uint32_t>(FloorDiv4(wx))) << 32u) |
                             static_cast<uint64_t>(static_cast<uint32_t>(FloorDiv4(wz)));
        if (auto it = qBiomes.find(key); it != qBiomes.end()) return it->second;
        uint16_t bid = 8u;
        char bname[48]{};
        QueryGenericBiomeSafe(biomeSrc, wx, wy, wz, bid, bname, sizeof(bname));
        qBiomes.emplace(key, bid);
        return bid;
    };

    thread_local std::vector<const void*> tlsVol;
    constexpr uint32_t kNetherHeight = 128u;
    uint32_t validCols = 0u;

    for (size_t ci = 0u; ci < uniqueChunks.size(); ++ci) {
        if (g_WorldEpoch.load(std::memory_order_acquire) != startEpoch) break;
        const int32_t cx = uniqueChunks[ci].first;
        const int32_t cz = uniqueChunks[ci].second;
        if (!InvokePrepareHeightsChunkSafe(netherGen, cx, cz, kNetherHeight, airPtr, tlsVol)) continue;

        for (uint32_t gz = 0u; gz < gridDim; ++gz) {
            const int32_t wz = originBlockZ + static_cast<int32_t>(gz * stepBlocks) + halfStep;
            if (FloorDiv16(wz) != cz) continue;
            const uint32_t lz = static_cast<uint32_t>(wz - (cz << 4));
            for (uint32_t gx = 0u; gx < gridDim; ++gx) {
                const int32_t wx = originBlockX + static_cast<int32_t>(gx * stepBlocks) + halfStep;
                if (FloorDiv16(wx) != cx) continue;
                const uint32_t lx = static_cast<uint32_t>(wx - (cx << 4));
                const size_t colBase = (static_cast<size_t>(lx) * 16u + lz) * kNetherHeight;

                BedrockHostColumnV2& col = outCols[gz * gridDim + gx];
                col = {};
                const uint16_t bid = getNetherBiome(wx, 48, wz);
                col.biomeId = bid;

                uint32_t floorTopRgb = netherrackRgb;
                uint32_t wallRgb     = netherrackRgb;
                if (bid == 178u)      { floorTopRgb = crimsonTopRgb; wallRgb = netherrackRgb; col.treeKind = BEDROCK_TREE_CRIMSON_FUNGI; }
                else if (bid == 179u) { floorTopRgb = warpedTopRgb;  wallRgb = netherrackRgb; col.treeKind = BEDROCK_TREE_WARPED_FUNGI;  }
                else if (bid == 180u) { floorTopRgb = soulSandRgb;   wallRgb = soulSandRgb;   }
                else if (bid == 181u) { floorTopRgb = basaltRgb;     wallRgb = basaltRgb;     col.treeKind = BEDROCK_TREE_BASALT_PILLARS; }

                // Scan bottom-up (y=0..127) to capture floor + lava sea (Y<=31) + ledges + ceiling!
                RawBlockKind curKind = RawBlockKind::Air;
                int32_t runBot = 0;
                auto flushRun = [&](RawBlockKind k, int32_t bot, int32_t top) {
                    if (k == RawBlockKind::Air || top < bot || col.spanCount >= BEDROCK_HOST_MAX_SPANS) return;
                    BedrockHostSpanV2 sp{};
                    sp.yBottom = static_cast<int16_t>(bot);
                    sp.yTop    = static_cast<int16_t>(top);
                    sp.biomeId = bid;
                    if (k == RawBlockKind::Lava) {
                        sp.topRgb24    = lavaRgb;
                        sp.sideRgb24   = lavaRgb;
                        sp.flags       = static_cast<uint8_t>(BEDROCK_SPAN_FLAG_SOLID | BEDROCK_SPAN_FLAG_EMISSIVE | BEDROCK_SPAN_FLAG_LAVA);
                        sp.blockLight4 = 15u;
                    } else {
                        const bool isCeiling = (top >= 118 && bot > 35);
                        sp.topRgb24  = isCeiling ? wallRgb : floorTopRgb;
                        sp.sideRgb24 = wallRgb;
                        sp.flags     = static_cast<uint8_t>(BEDROCK_SPAN_FLAG_SOLID | (isCeiling ? BEDROCK_SPAN_FLAG_CEILING : 0u));
                    }
                    col.spans[col.spanCount++] = sp;
                };

                for (int32_t y = 0; y < static_cast<int32_t>(kNetherHeight); ++y) {
                    const RawBlockKind k = ClassifyRawBlockPtrFast(tlsVol[colBase + static_cast<size_t>(y)], airPtr);
                    if (k != curKind) {
                        if (curKind != RawBlockKind::Air) flushRun(curKind, runBot, y - 1);
                        curKind = k;
                        runBot  = y;
                    }
                }
                if (curKind != RawBlockKind::Air) flushRun(curKind, runBot, static_cast<int32_t>(kNetherHeight) - 1);
                if (col.spanCount > 0u) ++validCols;
            }
        }
        ::SwitchToThread();
    }

    if (validCols > 0u && g_LoggedSampleV2Epoch[1].exchange(startEpoch, std::memory_order_acq_rel) != startEpoch) {
        HostLogFmt("INFO", "[HostWorldGenV2] Nether 3D EXACT OK: chunks=%zu valid=%u/%zu firstSpans=%u biomeId=%u",
                   uniqueChunks.size(), validCols, static_cast<size_t>(gridDim) * gridDim,
                   outCols[0].spanCount, outCols[0].biomeId);
    }
    return (validCols > 0u) ? 1 : 0;
}

int32_t SampleEndGridV2Locked(
    const void*          endGen,
    int32_t              originBlockX,
    int32_t              originBlockZ,
    uint32_t             stepBlocks,
    uint32_t             gridDim,
    uint64_t             startEpoch,
    BedrockHostColumnV2* outCols
) noexcept {
    if (endGen == nullptr || g_Off.rvaEndGenGetHeights == 0u) return 0;
    const auto& reg = BlockVisualRegistry::Instance();
    const uint32_t endStoneRgb = reg.ResolveBlockTopRgb("end_stone", 0xDBDE9Eu);
    const uint32_t obsidianRgb = reg.ResolveBlockTopRgb("obsidian", 0x1B1429u);

    const int32_t halfStep = static_cast<int32_t>(stepBlocks / 2u);
    std::vector<std::pair<int32_t, int32_t>> uniqueChunks;
    uniqueChunks.reserve(64u);
    for (uint32_t gz = 0u; gz < gridDim && uniqueChunks.size() <= 64u; ++gz) {
        const int32_t cz = FloorDiv16(originBlockZ + static_cast<int32_t>(gz * stepBlocks) + halfStep);
        for (uint32_t gx = 0u; gx < gridDim && uniqueChunks.size() <= 64u; ++gx) {
            const int32_t cx = FloorDiv16(originBlockX + static_cast<int32_t>(gx * stepBlocks) + halfStep);
            bool found = false;
            for (const auto& c : uniqueChunks) { if (c.first == cx && c.second == cz) { found = true; break; } }
            if (!found) uniqueChunks.emplace_back(cx, cz);
        }
    }

    float hGrid[297]{}; // 3 x 3 x 33 (8x4x8 blocks/cell over Y=0..128)
    uint32_t validCols = 0u;

    for (size_t ci = 0u; ci < uniqueChunks.size(); ++ci) {
        if (g_WorldEpoch.load(std::memory_order_acquire) != startEpoch) break;
        const int32_t cx = uniqueChunks[ci].first;
        const int32_t cz = uniqueChunks[ci].second;
        if (!InvokeEndGetHeightsSafe(endGen, cx, cz, hGrid)) continue;

        for (uint32_t gz = 0u; gz < gridDim; ++gz) {
            const int32_t wz = originBlockZ + static_cast<int32_t>(gz * stepBlocks) + halfStep;
            if (FloorDiv16(wz) != cz) continue;
            const uint32_t lz = static_cast<uint32_t>(wz - (cz << 4));
            const uint32_t czCell = lz >> 3u; // 0 or 1
            const float fz = static_cast<float>(lz & 7u) * 0.125f;

            for (uint32_t gx = 0u; gx < gridDim; ++gx) {
                const int32_t wx = originBlockX + static_cast<int32_t>(gx * stepBlocks) + halfStep;
                if (FloorDiv16(wx) != cx) continue;
                const uint32_t lx = static_cast<uint32_t>(wx - (cx << 4));
                const uint32_t cxCell = lx >> 3u; // 0 or 1
                const float fx = static_cast<float>(lx & 7u) * 0.125f;

                const uint32_t idx00 = (cxCell * 3u + czCell) * 33u;
                const uint32_t idx10 = ((cxCell + 1u) * 3u + czCell) * 33u;
                const uint32_t idx01 = idx00 + 33u;
                const uint32_t idx11 = idx10 + 33u;

                BedrockHostColumnV2& col = outCols[gz * gridDim + gx];
                col = {};
                col.biomeId = 9u; // the_end

                bool inSolid = false;
                int32_t runBot = 0;
                for (uint32_t cy = 0u; cy < 32u; ++cy) {
                    const float d000 = hGrid[idx00 + cy], d001 = hGrid[idx00 + cy + 1u];
                    const float d100 = hGrid[idx10 + cy], d101 = hGrid[idx10 + cy + 1u];
                    const float d010 = hGrid[idx01 + cy], d011 = hGrid[idx01 + cy + 1u];
                    const float d110 = hGrid[idx11 + cy], d111 = hGrid[idx11 + cy + 1u];
                    const float dBot = (d000 * (1.0f - fx) + d100 * fx) * (1.0f - fz) + (d010 * (1.0f - fx) + d110 * fx) * fz;
                    const float dTop = (d001 * (1.0f - fx) + d101 * fx) * (1.0f - fz) + (d011 * (1.0f - fx) + d111 * fx) * fz;
                    for (uint32_t sy = 0u; sy < 4u; ++sy) {
                        const int32_t y = static_cast<int32_t>(cy * 4u + sy);
                        const float dens = dBot + (dTop - dBot) * (static_cast<float>(sy) * 0.25f);
                        const bool solid = (dens > 0.0f);
                        if (solid && !inSolid) {
                            inSolid = true;
                            runBot  = y;
                        } else if (!solid && inSolid) {
                            inSolid = false;
                            if (col.spanCount < BEDROCK_HOST_MAX_SPANS) {
                                col.spans[col.spanCount++] = BedrockHostSpanV2{
                                    static_cast<int16_t>(runBot), static_cast<int16_t>(y - 1),
                                    endStoneRgb, endStoneRgb, 9u, BEDROCK_SPAN_FLAG_SOLID, 0u
                                };
                            }
                        }
                    }
                }
                if (inSolid && col.spanCount < BEDROCK_HOST_MAX_SPANS) {
                    col.spans[col.spanCount++] = BedrockHostSpanV2{
                        static_cast<int16_t>(runBot), 127,
                        endStoneRgb, endStoneRgb, 9u, BEDROCK_SPAN_FLAG_SOLID, 0u
                    };
                }

                // Iconic End Obsidian Pillar ring around (0, 0) at r=43 blocks (10 pillars)
                const int64_t distSq64 = static_cast<int64_t>(wx) * static_cast<int64_t>(wx) +
                                         static_cast<int64_t>(wz) * static_cast<int64_t>(wz);
                if (distSq64 >= 1300LL && distSq64 <= 2500LL && col.spanCount > 0u) {
                    for (int pi = 0; pi < 10; ++pi) {
                        const double ang = static_cast<double>(pi) * (2.0 * 3.14159265358979323846 / 10.0);
                        const int32_t px = static_cast<int32_t>(std::lround(42.0 * std::cos(ang)));
                        const int32_t pz = static_cast<int32_t>(std::lround(42.0 * std::sin(ang)));
                        const int32_t r  = 2 + (pi % 3);
                        const int32_t dx = wx - px, dz = wz - pz;
                        if (dx * dx + dz * dz <= r * r) {
                            const int16_t pillarTop = static_cast<int16_t>(76 + (pi * 3));
                            if (col.spanCount < BEDROCK_HOST_MAX_SPANS) {
                                col.spans[col.spanCount++] = BedrockHostSpanV2{
                                    col.spans[col.spanCount - 1u].yTop, pillarTop,
                                    obsidianRgb, obsidianRgb, 9u, BEDROCK_SPAN_FLAG_SOLID, 0u
                                };
                            }
                            break;
                        }
                    }
                } else if (distSq64 > 1000LL * 1000LL && col.spanCount > 0u) {
                    // Outer End islands: hint purple Chorus clusters (r > 1000m)
                    col.treeKind = BEDROCK_TREE_END_CHORUS;
                }

                if (col.spanCount > 0u) ++validCols;
            }
        }
    }

    if (validCols > 0u && g_LoggedSampleV2Epoch[2].exchange(startEpoch, std::memory_order_acq_rel) != startEpoch) {
        HostLogFmt("INFO", "[HostWorldGenV2] TheEnd 3D EXACT OK: chunks=%zu valid=%u/%zu",
                   uniqueChunks.size(), validCols, static_cast<size_t>(gridDim) * gridDim);
    }
    return 1; // Void columns in The End are valid!
}

// ============================================================================
// BedrockHostApiV2 C-ABI Exports
// ============================================================================

int32_t Api_GetDimensionInfo(int32_t dimId, BedrockHostDimensionInfoV2* outInfo) {
    if (outInfo == nullptr || outInfo->structSize < sizeof(BedrockHostDimensionInfoV2)) return 0;
    *outInfo = {};
    outInfo->structSize  = sizeof(BedrockHostDimensionInfoV2);
    outInfo->abiVersion  = BEDROCK_HOST_API_ABI_V2;
    outInfo->dimensionId = dimId;

    ::AcquireSRWLockShared(&g_GenLock);
    outInfo->samplerCaps = ComputeSamplerMaskLocked();
    const bool isFlat = (g_FlatGenPtr != nullptr);
    ::ReleaseSRWLockShared(&g_GenLock);

    if (dimId == 1) {
        outInfo->minY     = 0;
        outInfo->maxY     = 128;
        outInfo->seaLevel = 31;
        outInfo->flags    = BEDROCK_DIM_FLAG_NETHER | BEDROCK_DIM_FLAG_HAS_CEILING;
        return 1;
    }
    if (dimId == 2) {
        outInfo->minY     = 0;
        outInfo->maxY     = 128;
        outInfo->seaLevel = 0;
        outInfo->flags    = BEDROCK_DIM_FLAG_END;
        return 1;
    }
    outInfo->minY     = -64;
    outInfo->maxY     = 320;
    outInfo->seaLevel = 62;
    outInfo->flags    = BEDROCK_DIM_FLAG_HAS_SKYLIGHT | (isFlat ? BEDROCK_DIM_FLAG_FLAT : 0u);
    return 1;
}

int32_t Api_SampleColumnGridV2(
    int32_t              dimId,
    int32_t              originBlockX,
    int32_t              originBlockZ,
    uint32_t             stepBlocks,
    uint32_t             gridDim,
    uint32_t             qualityFlags,
    BedrockHostColumnV2* outCols
) {
    if (outCols == nullptr || gridDim == 0u || gridDim > 64u || stepBlocks == 0u) return 0;
    const size_t n = static_cast<size_t>(gridDim) * static_cast<size_t>(gridDim);
    std::memset(outCols, 0, n * sizeof(BedrockHostColumnV2));

    BedrockHostWorldMetaV1 meta{};
    meta.structSize = sizeof(meta);
    const bool haveMeta = (Api_GetWorldMetadata(&meta) != 0);

    const uint64_t startEpoch = g_WorldEpoch.load(std::memory_order_acquire);
    ::AcquireSRWLockShared(&g_GenLock);

    int32_t ok = 0;
    if (dimId == 0 && (g_FlatGenPtr != nullptr || (haveMeta && meta.generatorType == 2))) {
        int16_t flatY = -60;
        uint8_t flatCls = BEDROCK_SURFACE_GRASS;
        uint32_t flatRgb = BlockVisualRegistry::Instance().ResolveBlockTopRgb("grass", 0x79AE4Eu);
        uint32_t sideRgb = BlockVisualRegistry::Instance().ResolveBlockSideRgb("grass", 0x866043u);
        uint8_t  spanFlags = BEDROCK_SPAN_FLAG_SOLID;
        if (!TryReadFlatPrototypeSurfaceLocked(g_FlatGenPtr, flatY, flatCls, flatRgb, sideRgb, spanFlags)) {
            if (haveMeta && meta.flatLayersJson[0] != '\0') {
                ParseFlatSurfaceSummary(meta.flatLayersJson, flatY, flatCls, flatRgb);
            }
        }
        for (size_t i = 0u; i < n; ++i) {
            outCols[i].spanCount = 1u;
            outCols[i].biomeId   = 1u;
            outCols[i].spans[0]  = BedrockHostSpanV2{ -64, flatY, flatRgb, sideRgb, 1u, spanFlags, 0u };
        }
        ok = 1;
    } else if (dimId == 0 && g_OwGenPtr != nullptr) {
        ok = SampleOverworldGridV2Locked(g_OwGenPtr, g_OwBiomeSrcPtr, originBlockX, originBlockZ, stepBlocks, gridDim, qualityFlags, startEpoch, outCols);
    } else if (dimId == 1 && g_NetherGenPtr != nullptr) {
        ok = SampleNetherGridV2Locked(g_NetherGenPtr, g_NetherBiomeSrcPtr, originBlockX, originBlockZ, stepBlocks, gridDim, startEpoch, outCols);
    } else if (dimId == 2 && g_EndGenPtr != nullptr) {
        ok = SampleEndGridV2Locked(g_EndGenPtr, originBlockX, originBlockZ, stepBlocks, gridDim, startEpoch, outCols);
    }

    ::ReleaseSRWLockShared(&g_GenLock);
    return ok;
}

uint32_t Api_GetBlockVisualEpoch(void) {
    return BlockVisualRegistry::Instance().Epoch();
}

int32_t Api_QueryBlockVisualByName(const char* fullName, BedrockHostBlockVisualV2* outVis) {
    if (fullName == nullptr || outVis == nullptr) return 0;
    return BlockVisualRegistry::Instance().QueryBlockVisualByName(fullName, *outVis) ? 1 : 0;
}

int32_t Api_QueryBiomeVisualById(uint16_t biomeId, BedrockHostBiomeVisualV2* outVis) {
    if (outVis == nullptr) return 0;
    return BlockVisualRegistry::Instance().QueryBiomeVisualById(biomeId, *outVis) ? 1 : 0;
}

int32_t Api_GetCutoutMaskBuffer(const uint32_t** outWords, uint32_t* outWordCount, uint32_t* outMaskCount) {
    return BlockVisualRegistry::Instance().GetCutoutMaskBuffer(outWords, outWordCount, outMaskCount) ? 1 : 0;
}

uint32_t Api_LookupCutoutMaskId(const char* shortName) {
    if (shortName == nullptr) return 0u;
    return BlockVisualRegistry::Instance().LookupCutoutMaskId(shortName);
}

void Api_NotifyActiveWorldPath(const wchar_t* worldDirPath) {
    BlockVisualRegistry::Instance().NotifyActiveWorldPath(worldDirPath);
}

using FnHostGetExistingChunk = void(__fastcall*)(void* chunkSource, std::shared_ptr<void>* outChunk, const int32_t chunkPos[2]);

bool TryCallGetExistingChunkHostRaw(
    void*                  chunkSrc,
    FnHostGetExistingChunk fnGetChunk,
    std::shared_ptr<void>* outPtr,
    int32_t                cx,
    int32_t                cz
) noexcept {
    if (chunkSrc == nullptr || fnGetChunk == nullptr || outPtr == nullptr) return false;
    __try {
        ++g_HostSehProbeDepth;
        const int32_t cp[2]{ cx, cz };
        fnGetChunk(chunkSrc, outPtr, cp);
        --g_HostSehProbeDepth;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
        return false;
    }
}

uint32_t ReadLevelChunkPopulatedSubchunksSafe(const void* lcPtr) noexcept {
    if (lcPtr == nullptr) return 0u;
    uint32_t bits = 0u;
    __try {
        ++g_HostSehProbeDepth;
        const auto* lc = static_cast<const uint8_t*>(lcPtr);
        const int32_t minY = *reinterpret_cast<const int32_t*>(lc + g_Off.lcMin + 4u);
        const int32_t maxY = *reinterpret_cast<const int32_t*>(lc + g_Off.lcMax + 4u);
        if (minY >= -128 && maxY <= 512 && maxY > minY) {
            const auto* begin = *reinterpret_cast<const uint8_t* const*>(lc + g_Off.lcSubChunks);
            const auto* end   = *reinterpret_cast<const uint8_t* const*>(lc + g_Off.lcSubChunks + 8u);
            if (begin != nullptr && end > begin && g_Off.lcSubChunkSize >= 64u && g_Off.lcSubChunkSize <= 512u) {
                const size_t count = static_cast<size_t>(end - begin) / g_Off.lcSubChunkSize;
                for (size_t i = 0u; i < count && i < 32u; ++i) {
                    const int32_t worldY = minY + static_cast<int32_t>(i) * 16;
                    const int32_t bitIdx = (worldY >> 4) + 4;
                    if (bitIdx < 0 || bitIdx >= 24) continue;
                    const auto* sc = begin + i * g_Off.lcSubChunkSize;
                    const void* layer0 = *reinterpret_cast<const void* const*>(sc + g_Off.scBlocksReadPtr);
                    const void* layer1 = *reinterpret_cast<const void* const*>(sc + g_Off.scBlocksReadPtr + 8u);
                    if (layer0 != nullptr || layer1 != nullptr) {
                        bits |= (1u << static_cast<uint32_t>(bitIdx));
                    }
                }
            }
        }
        --g_HostSehProbeDepth;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
    }
    return bits;
}

FnHostGetExistingChunk ResolveGetExistingChunkFnSafe(void* cs) noexcept {
    if (cs == nullptr || !IsReadableUserMemory(cs, 16u, 7u)) return nullptr;
    FnHostGetExistingChunk fnGetChunk = nullptr;
    __try {
        ++g_HostSehProbeDepth;
        void* const* vtbl = *reinterpret_cast<void* const* const*>(cs);
        if (vtbl != nullptr && IsReadableUserMemory(vtbl, static_cast<size_t>(g_Off.csGetExistingChunkVidx + 1u) * 8u, 7u)) {
            fnGetChunk = reinterpret_cast<FnHostGetExistingChunk>(vtbl[g_Off.csGetExistingChunkVidx]);
        }
        --g_HostSehProbeDepth;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        --g_HostSehProbeDepth;
        fnGetChunk = nullptr;
    }
    return fnGetChunk;
}

int32_t Api_QueryLoadedChunkGridV2(
    int32_t   dimId,
    int32_t   originChunkX,
    int32_t   originChunkZ,
    uint32_t  gridDim,
    int32_t   centerChunkX,
    int32_t   centerChunkZ,
    uint32_t  scanRadiusChunks,
    uint32_t* outLoadedMask
) {
    if (outLoadedMask == nullptr || gridDim == 0u || gridDim > 128u) return -1;
    std::memset(outLoadedMask, 0, static_cast<size_t>(gridDim) * static_cast<size_t>(gridDim) * sizeof(uint32_t));
    if (!g_WorldActive.load(std::memory_order_acquire)) return -1;

    ::AcquireSRWLockShared(&g_ChunkSrcLock);
    void* const cs = (g_ActiveChunkSrcDimId == dimId) ? g_ActiveDimChunkSource : nullptr;
    FnHostGetExistingChunk fnGetChunk = ResolveGetExistingChunkFnSafe(cs);
    if (fnGetChunk == nullptr) {
        ::ReleaseSRWLockShared(&g_ChunkSrcLock);
        return -1;
    }

    const int32_t rad = static_cast<int32_t>(std::clamp<uint32_t>(scanRadiusChunks, 4u, 64u));
    const int32_t xMin = std::max(originChunkX, centerChunkX - rad);
    const int32_t xMax = std::min(originChunkX + static_cast<int32_t>(gridDim) - 1, centerChunkX + rad);
    const int32_t zMin = std::max(originChunkZ, centerChunkZ - rad);
    const int32_t zMax = std::min(originChunkZ + static_cast<int32_t>(gridDim) - 1, centerChunkZ + rad);

    int32_t loadedCount = 0;
    for (int32_t cz = zMin; cz <= zMax; ++cz) {
        const size_t rowBase = static_cast<size_t>(cz - originChunkZ) * static_cast<size_t>(gridDim);
        for (int32_t cx = xMin; cx <= xMax; ++cx) {
            std::shared_ptr<void> lc;
            if (!TryCallGetExistingChunkHostRaw(cs, fnGetChunk, &lc, cx, cz)) {
                lc.reset();
                continue;
            }
            if (lc.get() != nullptr) {
                const uint32_t subBits = ReadLevelChunkPopulatedSubchunksSafe(lc.get());
                outLoadedMask[rowBase + static_cast<size_t>(cx - originChunkX)] = 0x80000000u | (subBits & 0x00FFFFFFu);
                ++loadedCount;
            }
        }
    }

    ::ReleaseSRWLockShared(&g_ChunkSrcLock);

    const uint64_t curEpoch = g_WorldEpoch.load(std::memory_order_acquire);
    if (loadedCount > 0 && g_LoggedChunkSrcEpoch.exchange(curEpoch, std::memory_order_acq_rel) != curEpoch) {
        HostLogFmt("INFO", "[HostChunk] QueryLoadedChunkGridV2 active: dim=%d center=(%d,%d) rad=%d loadedChunks=%d",
                   dimId, centerChunkX, centerChunkZ, rad, loadedCount);
    }
    return loadedCount;
}

static const BedrockHostApiV1 g_HostApiTable = {
    sizeof(BedrockHostApiV1),
    BEDROCK_HOST_API_ABI_V1,
    &Api_IsWorldActive,
    &Api_GetWorldEpoch,
    &Api_GetWorldMetadata,
    &Api_SampleTerrainGrid,
    &Api_NotifyActiveDimension,
    &Api_NotifyWorldReset,
    &Api_LogMessage,
    &Api_BeginSehProbe,
    &Api_EndSehProbe
};

uint32_t Api_SetPassSkipFlags(uint32_t mask) {
    return HostStageSuppressor::Instance().SetPassSkipFlags(mask);
}

uint32_t Api_GetPassSkipFlags(void) {
    return HostStageSuppressor::Instance().GetPassSkipFlags();
}

void Api_NotifyShadowPassState(uint32_t isShadowPass) {
    HostStageSuppressor::Instance().NotifyShadowPassState(isShadowPass);
}

int32_t Api_GetSuppressedStageStats(BedrockHostStageStatsV3* outStats) {
    return HostStageSuppressor::Instance().GetStats(outStats);
}

int32_t Api_GetBlockTextureAtlasV3(
    const uint8_t** outAlbedoRgba,
    const uint8_t** outMersRgba,
    uint32_t*       outTileSize,
    uint32_t*       outTileCount,
    uint32_t*       outEpoch
) {
    return BlockVisualRegistry::Instance().GetBlockTextureAtlas(
        outAlbedoRgba, outMersRgba, outTileSize, outTileCount, outEpoch
    ) ? 1 : 0;
}

int32_t Api_QueryBlockTileIdsByNameV3(const char* fullName, BedrockHostBlockTileV3* outTile) {
    if (fullName == nullptr || outTile == nullptr) return 0;
    return BlockVisualRegistry::Instance().QueryBlockTileByName(fullName, *outTile) ? 1 : 0;
}

static const BedrockHostApiV2 g_HostApiV2Table = {
    sizeof(BedrockHostApiV2),
    BEDROCK_HOST_API_ABI_V2,
    &g_HostApiTable,
    &Api_GetDimensionInfo,
    &Api_SampleColumnGridV2,
    &Api_GetBlockVisualEpoch,
    &Api_QueryBlockVisualByName,
    &Api_QueryBiomeVisualById,
    &Api_GetCutoutMaskBuffer,
    &Api_LookupCutoutMaskId,
    &Api_NotifyActiveWorldPath,
    &Api_QueryLoadedChunkGridV2
};

static const BedrockHostApiV3 g_HostApiV3Table = {
    sizeof(BedrockHostApiV3),
    BEDROCK_HOST_API_ABI_V3,
    &g_HostApiV2Table,
    &Api_SetPassSkipFlags,
    &Api_GetPassSkipFlags,
    &Api_NotifyShadowPassState,
    &Api_GetSuppressedStageStats,
    &Api_GetBlockTextureAtlasV3,
    &Api_QueryBlockTileIdsByNameV3
};

void RegistryLogCallback(const char* level, const char* msg) {
    WriteUnifiedLog("HOST", level, msg);
}

DWORD WINAPI HostInitThread(LPVOID) {
    if (g_Initialized.exchange(true, std::memory_order_acq_rel)) return 0u;
    // S-06: Pin BedrockInjector.dll for process lifetime to prevent DLL_PROCESS_DETACH loader-lock UAF
    if (g_SelfModule != nullptr) {
        HMODULE hPinned = nullptr;
        ::GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            reinterpret_cast<LPCWSTR>(g_SelfModule),
            &hPinned
        );
    }
    InitDirectories();
    RegisterVehModRange(::GetModuleHandleW(nullptr), "Minecraft.Windows.exe");
    RegisterVehModRange(g_SelfModule, "BedrockInjector.dll");
    g_VehHandle = ::AddVectoredExceptionHandler(1u, HostVehHandler);
    HostLogFmt("INFO", "=== BedrockInjector.dll Host Runtime v2.0 starting (PID=%lu) ===", ::GetCurrentProcessId());

    // Start asynchronous active resource-pack + colormap + cutout mask scan immediately (< 30 ms)
    BlockVisualRegistry::Instance().InitializeAsync(&RegistryLogCallback);

    if (LoadHostOffsets() && g_Off.verified) {
        MH_Initialize();
        auto installHook = [&](uintptr_t rva, void* detour, void** orig, const char* label) {
            if (rva == 0u) return;
            void* target = reinterpret_cast<void*>(g_Off.moduleBase + rva);
            if (MH_CreateHook(target, detour, orig) == MH_OK && MH_EnableHook(target) == MH_OK) {
                HostLogFmt("INFO", "[HostHooks] Hooked %s @ 0x%llX", label, static_cast<unsigned long long>(rva));
            } else {
                HostLogFmt("WARN", "[HostHooks] Failed to hook %s @ 0x%llX", label, static_cast<unsigned long long>(rva));
            }
        };

        installHook(g_Off.rvaOwGenCtor,     reinterpret_cast<void*>(&DetourOwGenCtor),     reinterpret_cast<void**>(&g_OrigOwGenCtor),     "OverworldGeneratorMultinoise::ctor");
        installHook(g_Off.rvaOwGenDtor,     reinterpret_cast<void*>(&DetourOwGenDtor),     reinterpret_cast<void**>(&g_OrigOwGenDtor),     "OverworldGeneratorMultinoise::dtor");
        installHook(g_Off.rvaOw2dGenCtor,   reinterpret_cast<void*>(&DetourOw2dGenCtor),   reinterpret_cast<void**>(&g_OrigOw2dGenCtor),   "OverworldGenerator2d::ctor");
        installHook(g_Off.rvaOw2dGenDtor,   reinterpret_cast<void*>(&DetourOw2dGenDtor),   reinterpret_cast<void**>(&g_OrigOw2dGenDtor),   "OverworldGenerator2d::dtor");
        installHook(g_Off.rvaNetherGenCtor, reinterpret_cast<void*>(&DetourNetherGenCtor), reinterpret_cast<void**>(&g_OrigNetherGenCtor), "NetherGenerator::ctor");
        installHook(g_Off.rvaNetherGenDtor, reinterpret_cast<void*>(&DetourNetherGenDtor), reinterpret_cast<void**>(&g_OrigNetherGenDtor), "NetherGenerator::dtor");
        installHook(g_Off.rvaEndGenCtor,    reinterpret_cast<void*>(&DetourEndGenCtor),    reinterpret_cast<void**>(&g_OrigEndGenCtor),    "TheEndGenerator::ctor");
        installHook(g_Off.rvaEndGenDtor,    reinterpret_cast<void*>(&DetourEndGenDtor),    reinterpret_cast<void**>(&g_OrigEndGenDtor),    "TheEndGenerator::dtor");
        installHook(g_Off.rvaFlatGenCtor,   reinterpret_cast<void*>(&DetourFlatGenCtor),   reinterpret_cast<void**>(&g_OrigFlatGenCtor),   "FlatWorldGenerator::ctor");
        installHook(g_Off.rvaFlatGenDtor,   reinterpret_cast<void*>(&DetourFlatGenDtor),   reinterpret_cast<void**>(&g_OrigFlatGenDtor),   "FlatWorldGenerator::dtor");

        // Phase 3: PE-key-guarded CPU render-stage suppression (BedrockHostApiV3)
        HostStageSuppressor::Instance().Initialize(
            g_Off.moduleBase,
            g_Off.peKey,
            &RegistryLogCallback,
            &Api_BeginSehProbe,
            &Api_EndSehProbe
        );
    }
    HostLogFmt("INFO", "=== BedrockInjector.dll Host Runtime ready (BedrockHostApiV1 + V2 + V3 + BlockVisualRegistry + All-Dim 3D Gen active) ===");
    return 0u;
}

} // namespace
} // namespace bedrockinjector::host

extern "C" __declspec(dllexport) const BedrockHostApiV1* BedrockInjector_QueryHostApiV1(uint32_t abiVersion) {
    if (abiVersion != BEDROCK_HOST_API_ABI_V1) return nullptr;
    if (HMODULE hVpt = ::GetModuleHandleW(L"VibrantPT.dll")) {
        bedrockinjector::host::RegisterVehModRange(hVpt, "VibrantPT.dll");
    }
    if (HMODULE hLod = ::GetModuleHandleW(L"BedrockLOD.dll")) {
        bedrockinjector::host::RegisterVehModRange(hLod, "BedrockLOD.dll");
    }
    return &bedrockinjector::host::g_HostApiTable;
}

extern "C" __declspec(dllexport) const BedrockHostApiV2* BedrockInjector_QueryHostApiV2(uint32_t abiVersion) {
    if (abiVersion != BEDROCK_HOST_API_ABI_V2) return nullptr;
    if (HMODULE hVpt = ::GetModuleHandleW(L"VibrantPT.dll")) {
        bedrockinjector::host::RegisterVehModRange(hVpt, "VibrantPT.dll");
    }
    if (HMODULE hLod = ::GetModuleHandleW(L"BedrockLOD.dll")) {
        bedrockinjector::host::RegisterVehModRange(hLod, "BedrockLOD.dll");
    }
    return &bedrockinjector::host::g_HostApiV2Table;
}

extern "C" __declspec(dllexport) const BedrockHostApiV3* BedrockInjector_QueryHostApiV3(uint32_t abiVersion) {
    if (abiVersion != BEDROCK_HOST_API_ABI_V3) return nullptr;
    if (HMODULE hVpt = ::GetModuleHandleW(L"VibrantPT.dll")) {
        bedrockinjector::host::RegisterVehModRange(hVpt, "VibrantPT.dll");
    }
    if (HMODULE hLod = ::GetModuleHandleW(L"BedrockLOD.dll")) {
        bedrockinjector::host::RegisterVehModRange(hLod, "BedrockLOD.dll");
    }
    return &bedrockinjector::host::g_HostApiV3Table;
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
            if (bedrockinjector::host::g_LogHandle != INVALID_HANDLE_VALUE) {
                ::CloseHandle(bedrockinjector::host::g_LogHandle);
                bedrockinjector::host::g_LogHandle = INVALID_HANDLE_VALUE;
            }
        }
    }
    return TRUE;
}
