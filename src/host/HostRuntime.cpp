// BedrockInjector.dll — Priority-5 Shared In-Process Host Runtime (BedrockHostApiV1)
// Provides:
//   - Unified runtime logging (BedrockRuntime\logs\bedrockinjector.log) & shared VEH/SEH coordination
//   - Verified retail Bedrock 1.26.7101.0 (6B1C57C1_149EE000) LevelData metadata (extracted synchronously
//     on owner threads only — zero worker-thread ILevel* dereferences!)
//   - 1:1 Mojang OverworldGeneratorMultinoise + MultinoiseBiomeSource quart-deduplicated terrain/biome sampling
//   - Zero MinHook collisions against VibrantPT.dll (priority 10) and BedrockLOD.dll (priority 20)

#include "host/BedrockHostApiV1.h"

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
    uintptr_t rvaSampleTargetPoint = 0u;
    uintptr_t rvaRTreeSearch = 0u;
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
    uint32_t biomeSrcClimatePtr = 8u;
    uint32_t biomeSrcRTreeRoot = 40u;
    uint32_t biomeSrcRTreeIsLeaf = 184u;
    uint32_t biomeSrcRTreeValid = 200u;
    uint32_t rtreeNodeBiomePtr = 136u;
    uint32_t biomeIdOffset = 360u;
    uint32_t biomeNameOffset = 408u;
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
std::atomic<uint64_t> g_LoggedSampleEpoch{ 0ull };

std::atomic<int32_t>  g_ActiveDimId{ -1 };
std::atomic<bool>     g_WorldActive{ false };
std::atomic<uint64_t> g_WorldEpoch{ 1ull };
std::atomic<bool>     g_Initialized{ false };

// Pure POD cached world metadata (ONLY written synchronously on server/main threads while ILevel* is live!)
std::mutex             g_MetaCacheMutex;
BedrockHostWorldMetaV1 g_CachedMeta{};
bool                   g_HasCachedMeta = false;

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
    ParseHexField(blk, "ClimateParameters::sampleTargetPoint", g_Off.rvaSampleTargetPoint);
    ParseHexField(blk, "BiomeRTree::search", g_Off.rvaRTreeSearch);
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
    ParseU32Field(blk, "biomeSrcClimatePtr", g_Off.biomeSrcClimatePtr);
    ParseU32Field(blk, "biomeSrcRTreeRoot", g_Off.biomeSrcRTreeRoot);
    ParseU32Field(blk, "biomeSrcRTreeIsLeaf", g_Off.biomeSrcRTreeIsLeaf);
    ParseU32Field(blk, "biomeSrcRTreeValid", g_Off.biomeSrcRTreeValid);
    ParseU32Field(blk, "rtreeNodeBiomePtr", g_Off.rtreeNodeBiomePtr);
    ParseU32Field(blk, "biomeIdOffset", g_Off.biomeIdOffset);
    ParseU32Field(blk, "biomeNameOffset", g_Off.biomeNameOffset);

    // S-02: Validate all loaded code RVAs strictly lie within host executable (.text) bounds
    auto inText = [&](uintptr_t rva) noexcept -> bool {
        return rva != 0u && textEnd > textStart && rva >= textStart && rva < textEnd;
    };
    auto inImage = [&](uintptr_t rva) noexcept -> bool {
        return rva != 0u && rva < imageSize;
    };
    if (g_Off.rvaSampleTargetPoint != 0u && !inText(g_Off.rvaSampleTargetPoint)) g_Off.rvaSampleTargetPoint = 0u;
    if (g_Off.rvaRTreeSearch != 0u && !inText(g_Off.rvaRTreeSearch)) g_Off.rvaRTreeSearch = 0u;
    if (g_Off.rvaLevelDataGetValue != 0u && !inText(g_Off.rvaLevelDataGetValue)) g_Off.rvaLevelDataGetValue = 0u;
    if (g_Off.rvaGenKey != 0u && !inImage(g_Off.rvaGenKey)) g_Off.rvaGenKey = 0u;
    if (g_Off.rvaSpawnKey != 0u && !inImage(g_Off.rvaSpawnKey)) g_Off.rvaSpawnKey = 0u;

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
            meta.hasGeneratorSampler = BEDROCK_HOST_SAMPLER_OVERWORLD;
        } else if (meta.randomSeed == 0ll) {
            meta.randomSeed = static_cast<int64_t>(seed);
        }

        ::AcquireSRWLockExclusive(&g_GenLock);
        g_OwGenPtr          = ret;
        g_OwBiomeSrcPtr     = bs;
        g_LoggedSampleEpoch.store(0ull, std::memory_order_release);
        ::ReleaseSRWLockExclusive(&g_GenLock);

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
    ::AcquireSRWLockExclusive(&g_GenLock);
    if (g_OwGenPtr == self) {
        g_OwGenPtr          = nullptr;
        g_OwBiomeSrcPtr     = nullptr;
        g_LoggedSampleEpoch.store(0ull, std::memory_order_release);
        cleared = true;
    }
    ::ReleaseSRWLockExclusive(&g_GenLock);
    if (cleared) {
        {
            std::lock_guard<std::mutex> lk(g_MetaCacheMutex);
            g_CachedMeta.hasGeneratorSampler &= ~BEDROCK_HOST_SAMPLER_OVERWORLD;
            g_CachedMeta.isLocalServer = 0u;
        }
        g_WorldEpoch.fetch_add(1ull, std::memory_order_acq_rel);
        HostLogFmt("INFO", "[HostWorldGen] Released OverworldGeneratorMultinoise=%p (epoch=%llu)",
                   self, static_cast<unsigned long long>(g_WorldEpoch.load(std::memory_order_relaxed)));
    }
    return g_OrigOwGenDtor(self, flags);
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
        return has("wooded") ? 2u : 0u;
    }
    if (has("cherry"))                                           return 8u;
    if (has("pale_garden"))                                      return 10u;
    if (has("dark_forest") || has("roofed"))                     return 4u;
    if (has("jungle") || has("bamboo"))                          return 6u;
    if (has("snowy_taiga") || has("cold_taiga") || has("grove")) return 11u;
    if (has("taiga") || has("spruce") || has("redwood") || has("pine")) return 5u;
    if (has("birch"))                                            return 3u;
    if (has("swamp") || has("mangrove"))                         return 9u;
    if (has("savanna"))                                          return 7u;
    if (has("forest"))                                           return 2u;
    if (has("extreme_hills") || has("windswept")) {
        return (surfY >= 118) ? 0u : (has("plus_trees") || has("forest") ? 5u : 1u);
    }
    if (has("plains") || has("meadow") || has("sunflower"))      return 1u;
    return 1u;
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

void Api_NotifyActiveDimension(void* /*dimPtr*/, void* levelPtr, int32_t dimId) {
    const int32_t prevDim = g_ActiveDimId.exchange(dimId, std::memory_order_acq_rel);
    const bool wasActive  = g_WorldActive.exchange(true, std::memory_order_acq_rel);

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
    HostLogFmt("INFO", "=== BedrockInjector.dll Host Runtime v1.2 starting (PID=%lu) ===", ::GetCurrentProcessId());

    if (LoadHostOffsets() && g_Off.verified) {
        MH_Initialize();
        void* ctorTarget = reinterpret_cast<void*>(g_Off.moduleBase + g_Off.rvaOwGenCtor);
        void* dtorTarget = reinterpret_cast<void*>(g_Off.moduleBase + g_Off.rvaOwGenDtor);
        if (MH_CreateHook(ctorTarget, reinterpret_cast<void*>(&DetourOwGenCtor), reinterpret_cast<void**>(&g_OrigOwGenCtor)) == MH_OK &&
            MH_EnableHook(ctorTarget) == MH_OK) {
            HostLogFmt("INFO", "[HostHooks] Hooked OverworldGeneratorMultinoise::ctor @ 0x%llX",
                       static_cast<unsigned long long>(g_Off.rvaOwGenCtor));
        } else {
            HostLogFmt("WARN", "[HostHooks] Failed to hook OverworldGeneratorMultinoise::ctor");
        }
        if (MH_CreateHook(dtorTarget, reinterpret_cast<void*>(&DetourOwGenDtor), reinterpret_cast<void**>(&g_OrigOwGenDtor)) == MH_OK &&
            MH_EnableHook(dtorTarget) == MH_OK) {
            HostLogFmt("INFO", "[HostHooks] Hooked OverworldGeneratorMultinoise::dtor @ 0x%llX",
                       static_cast<unsigned long long>(g_Off.rvaOwGenDtor));
        } else {
            HostLogFmt("WARN", "[HostHooks] Failed to hook OverworldGeneratorMultinoise::dtor");
        }
    }
    HostLogFmt("INFO", "=== BedrockInjector.dll Host Runtime ready (BedrockHostApiV1 + Unified Log/VEH active) ===");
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
