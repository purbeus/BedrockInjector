// BedrockInjector Lightweight version.dll Proxy Loader (WineGDK / BedrockOnLinux / Steam Deck)
// Forwards all 17 Windows System32 version.dll exports to the real system DLL and loads
// enabled mods from bedrock_mods.json in ascending priority order (5 -> 10 -> 20) in-process
// without requiring CreateRemoteThread or NVIDIA Streamline DLLs.
//
// Usage under WineGDK / Proton (Steam Deck):
//   Place version.dll beside Minecraft.Windows.exe (with bedrock_mods.json or BedrockRuntime_v2/)
//   and set launch option: WINEDLLOVERRIDES="version=n,b" %command%

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include "Manifest.h"

#include <atomic>
#include <cstdio>
#include <cwchar>
#include <filesystem>
#include <string>
#include <vector>

// Exact Windows System32 version.dll export table (ordinals @1..@17)
#pragma comment(linker, "/export:GetFileVersionInfoA=Proxy_GetFileVersionInfoA,@1")
#pragma comment(linker, "/export:GetFileVersionInfoByHandle=Proxy_GetFileVersionInfoByHandle,@2")
#pragma comment(linker, "/export:GetFileVersionInfoExA=Proxy_GetFileVersionInfoExA,@3")
#pragma comment(linker, "/export:GetFileVersionInfoExW=Proxy_GetFileVersionInfoExW,@4")
#pragma comment(linker, "/export:GetFileVersionInfoSizeA=Proxy_GetFileVersionInfoSizeA,@5")
#pragma comment(linker, "/export:GetFileVersionInfoSizeExA=Proxy_GetFileVersionInfoSizeExA,@6")
#pragma comment(linker, "/export:GetFileVersionInfoSizeExW=Proxy_GetFileVersionInfoSizeExW,@7")
#pragma comment(linker, "/export:GetFileVersionInfoSizeW=Proxy_GetFileVersionInfoSizeW,@8")
#pragma comment(linker, "/export:GetFileVersionInfoW=Proxy_GetFileVersionInfoW,@9")
#pragma comment(linker, "/export:VerFindFileA=Proxy_VerFindFileA,@10")
#pragma comment(linker, "/export:VerFindFileW=Proxy_VerFindFileW,@11")
#pragma comment(linker, "/export:VerInstallFileA=Proxy_VerInstallFileA,@12")
#pragma comment(linker, "/export:VerInstallFileW=Proxy_VerInstallFileW,@13")
#pragma comment(linker, "/export:VerLanguageNameA=Proxy_VerLanguageNameA,@14")
#pragma comment(linker, "/export:VerLanguageNameW=Proxy_VerLanguageNameW,@15")
#pragma comment(linker, "/export:VerQueryValueA=Proxy_VerQueryValueA,@16")
#pragma comment(linker, "/export:VerQueryValueW=Proxy_VerQueryValueW,@17")

namespace {

using FnGetFileVersionInfoA        = BOOL(WINAPI*)(LPCSTR, DWORD, DWORD, LPVOID);
using FnGetFileVersionInfoByHandle = DWORD(WINAPI*)(DWORD, HANDLE, LPVOID*, PDWORD);
using FnGetFileVersionInfoExA      = BOOL(WINAPI*)(DWORD, LPCSTR, DWORD, DWORD, LPVOID);
using FnGetFileVersionInfoExW      = BOOL(WINAPI*)(DWORD, LPCWSTR, DWORD, DWORD, LPVOID);
using FnGetFileVersionInfoSizeA    = DWORD(WINAPI*)(LPCSTR, LPDWORD);
using FnGetFileVersionInfoSizeExA  = DWORD(WINAPI*)(DWORD, LPCSTR, LPDWORD);
using FnGetFileVersionInfoSizeExW  = DWORD(WINAPI*)(DWORD, LPCWSTR, LPDWORD);
using FnGetFileVersionInfoSizeW    = DWORD(WINAPI*)(LPCWSTR, LPDWORD);
using FnGetFileVersionInfoW        = BOOL(WINAPI*)(LPCWSTR, DWORD, DWORD, LPVOID);
using FnVerFindFileA               = DWORD(WINAPI*)(DWORD, LPCSTR, LPCSTR, LPCSTR, LPSTR, PUINT, LPSTR, PUINT);
using FnVerFindFileW               = DWORD(WINAPI*)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, PUINT, LPWSTR, PUINT);
using FnVerInstallFileA            = DWORD(WINAPI*)(DWORD, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPSTR, PUINT);
using FnVerInstallFileW            = DWORD(WINAPI*)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, PUINT);
using FnVerLanguageNameA           = DWORD(WINAPI*)(DWORD, LPSTR, DWORD);
using FnVerLanguageNameW           = DWORD(WINAPI*)(DWORD, LPWSTR, DWORD);
using FnVerQueryValueA             = BOOL(WINAPI*)(LPCVOID, LPCSTR, LPVOID*, PUINT);
using FnVerQueryValueW             = BOOL(WINAPI*)(LPCVOID, LPCWSTR, LPVOID*, PUINT);

struct RealVersionTable {
    HMODULE                      hMod = nullptr;
    FnGetFileVersionInfoA        pGetFileVersionInfoA        = nullptr;
    FnGetFileVersionInfoByHandle pGetFileVersionInfoByHandle = nullptr;
    FnGetFileVersionInfoExA      pGetFileVersionInfoExA      = nullptr;
    FnGetFileVersionInfoExW      pGetFileVersionInfoExW      = nullptr;
    FnGetFileVersionInfoSizeA    pGetFileVersionInfoSizeA    = nullptr;
    FnGetFileVersionInfoSizeExA  pGetFileVersionInfoSizeExA  = nullptr;
    FnGetFileVersionInfoSizeExW  pGetFileVersionInfoSizeExW  = nullptr;
    FnGetFileVersionInfoSizeW    pGetFileVersionInfoSizeW    = nullptr;
    FnGetFileVersionInfoW        pGetFileVersionInfoW        = nullptr;
    FnVerFindFileA               pVerFindFileA               = nullptr;
    FnVerFindFileW               pVerFindFileW               = nullptr;
    FnVerInstallFileA            pVerInstallFileA            = nullptr;
    FnVerInstallFileW            pVerInstallFileW            = nullptr;
    FnVerLanguageNameA           pVerLanguageNameA           = nullptr;
    FnVerLanguageNameW           pVerLanguageNameW           = nullptr;
    FnVerQueryValueA             pVerQueryValueA             = nullptr;
    FnVerQueryValueW             pVerQueryValueW             = nullptr;
};

HMODULE          g_SelfModule = nullptr;
INIT_ONCE        g_RealInitOnce = INIT_ONCE_STATIC_INIT;
RealVersionTable g_Real{};

BOOL CALLBACK InitRealVersionDllOnce(PINIT_ONCE, PVOID, PVOID*) noexcept {
    wchar_t sysDir[MAX_PATH]{};
    const UINT n = ::GetSystemDirectoryW(sysDir, MAX_PATH);
    if (n == 0u || n >= MAX_PATH - 16u) return TRUE;

    std::wstring realPath(sysDir, n);
    if (!realPath.empty() && realPath.back() != L'\\') realPath.push_back(L'\\');
    realPath += L"version.dll";

    HMODULE h = ::LoadLibraryExW(realPath.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!h) h = ::LoadLibraryW(realPath.c_str());
    if (!h || h == g_SelfModule) return TRUE;

    g_Real.hMod = h;
    auto bind = [&](auto& fn, const char* name) noexcept {
        fn = reinterpret_cast<std::remove_reference_t<decltype(fn)>>(::GetProcAddress(h, name));
    };
    bind(g_Real.pGetFileVersionInfoA,        "GetFileVersionInfoA");
    bind(g_Real.pGetFileVersionInfoByHandle, "GetFileVersionInfoByHandle");
    bind(g_Real.pGetFileVersionInfoExA,      "GetFileVersionInfoExA");
    bind(g_Real.pGetFileVersionInfoExW,      "GetFileVersionInfoExW");
    bind(g_Real.pGetFileVersionInfoSizeA,    "GetFileVersionInfoSizeA");
    bind(g_Real.pGetFileVersionInfoSizeExA,  "GetFileVersionInfoSizeExA");
    bind(g_Real.pGetFileVersionInfoSizeExW,  "GetFileVersionInfoSizeExW");
    bind(g_Real.pGetFileVersionInfoSizeW,    "GetFileVersionInfoSizeW");
    bind(g_Real.pGetFileVersionInfoW,        "GetFileVersionInfoW");
    bind(g_Real.pVerFindFileA,               "VerFindFileA");
    bind(g_Real.pVerFindFileW,               "VerFindFileW");
    bind(g_Real.pVerInstallFileA,            "VerInstallFileA");
    bind(g_Real.pVerInstallFileW,            "VerInstallFileW");
    bind(g_Real.pVerLanguageNameA,           "VerLanguageNameA");
    bind(g_Real.pVerLanguageNameW,           "VerLanguageNameW");
    bind(g_Real.pVerQueryValueA,             "VerQueryValueA");
    bind(g_Real.pVerQueryValueW,             "VerQueryValueW");
    return TRUE;
}

inline const RealVersionTable& EnsureRealVersion() noexcept {
    ::InitOnceExecuteOnce(&g_RealInitOnce, &InitRealVersionDllOnce, nullptr, nullptr);
    return g_Real;
}

const char* GetWineVersionString() noexcept {
    HMODULE hNtdll = ::GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return nullptr;
    using FnWineGetVersion = const char*(__cdecl*)();
    auto fn = reinterpret_cast<FnWineGetVersion>(::GetProcAddress(hNtdll, "wine_get_version"));
    return fn ? fn() : nullptr;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

bool EnvFlagIsOne(const wchar_t* name) noexcept {
    wchar_t buf[16]{};
    const DWORD n = ::GetEnvironmentVariableW(name, buf, static_cast<DWORD>(std::size(buf)));
    return (n > 0u && buf[0] == L'1');
}

std::filesystem::path GetModuleDirectory(HMODULE hMod) {
    wchar_t buf[MAX_PATH]{};
    const DWORD n = ::GetModuleFileNameW(hMod, buf, MAX_PATH);
    if (n == 0u || n >= MAX_PATH) return {};
    return std::filesystem::path(buf).parent_path();
}

bool IsTargetMinecraftHost() noexcept {
    if (EnvFlagIsOne(L"BEDROCK_PROXY_DISABLE")) return false;
    if (EnvFlagIsOne(L"BEDROCK_PROXY_FORCE")) return true;
    wchar_t exeBuf[MAX_PATH]{};
    const DWORD n = ::GetModuleFileNameW(nullptr, exeBuf, MAX_PATH);
    if (n == 0u || n >= MAX_PATH) return false;
    const wchar_t* fname = exeBuf;
    for (const wchar_t* p = exeBuf; *p != L'\0'; ++p) {
        if (*p == L'\\' || *p == L'/') fname = p + 1;
    }
    return (_wcsicmp(fname, L"Minecraft.Windows.exe") == 0);
}

void AppendProxyLog(const std::filesystem::path& logsDir, const char* level, const std::string& msg) noexcept {
    std::error_code ec;
    std::filesystem::create_directories(logsDir, ec);
    const auto logPath = logsDir / L"bedrockinjector_proxy.log";
    HANDLE hFile = ::CreateFileW(logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return;
    SYSTEMTIME st{};
    ::GetLocalTime(&st);
    char hdr[96]{};
    const int n = std::snprintf(hdr, sizeof(hdr), "[%02u:%02u:%02u.%03u] [PROXY] [%s] ",
                                st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
                                level ? level : "INFO");
    DWORD wr = 0u;
    if (n > 0) ::WriteFile(hFile, hdr, static_cast<DWORD>(n), &wr, nullptr);
    if (!msg.empty()) ::WriteFile(hFile, msg.data(), static_cast<DWORD>(msg.size()), &wr, nullptr);
    ::WriteFile(hFile, "\r\n", 2u, &wr, nullptr);
    ::CloseHandle(hFile);
}

std::filesystem::path LocateModsManifest(const std::filesystem::path& proxyDir, const std::filesystem::path& exeDir) {
    std::error_code ec;
    wchar_t envBuf[MAX_PATH]{};
    if (::GetEnvironmentVariableW(L"BEDROCK_MODS_MANIFEST", envBuf, MAX_PATH) > 0u) {
        const std::filesystem::path p(envBuf);
        if (std::filesystem::is_regular_file(p, ec)) return p;
    }
    if (::GetEnvironmentVariableW(L"BEDROCK_RUNTIME_DIR", envBuf, MAX_PATH) > 0u) {
        const std::filesystem::path p = std::filesystem::path(envBuf) / L"bedrock_mods.json";
        if (std::filesystem::is_regular_file(p, ec)) return p;
    }
    const std::filesystem::path candidates[] = {
        proxyDir / L"bedrock_mods.json",
        proxyDir / L"BedrockRuntime_v2" / L"bedrock_mods.json",
        proxyDir / L"BedrockRuntime" / L"bedrock_mods.json",
        exeDir / L"bedrock_mods.json",
    };
    for (const auto& c : candidates) {
        if (!c.empty() && std::filesystem::is_regular_file(c, ec)) return c;
    }
    return proxyDir.empty() ? (exeDir / L"bedrock_mods.json") : (proxyDir / L"bedrock_mods.json");
}

DWORD WINAPI ProxyLoaderThread(LPVOID lpParam) {
    // Pin version.dll for process lifetime so forwarded exports & thread code stay resident
    if (auto hSelf = static_cast<HMODULE>(lpParam)) {
        HMODULE hPinned = nullptr;
        ::GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            reinterpret_cast<LPCWSTR>(hSelf),
            &hPinned
        );
    }

    // Warm real System32\version.dll outside loader lock
    EnsureRealVersion();

    const std::filesystem::path proxyDir = GetModuleDirectory(g_SelfModule);
    const std::filesystem::path exeDir   = GetModuleDirectory(nullptr);
    const std::filesystem::path manPath  = LocateModsManifest(proxyDir, exeDir);
    const std::filesystem::path baseDir  = manPath.has_parent_path() ? manPath.parent_path() : proxyDir;
    const std::filesystem::path logsDir  = baseDir / L"logs";

    const char* wineVer = GetWineVersionString();
    const bool underWine = (wineVer != nullptr);
    AppendProxyLog(logsDir, "INFO",
        std::string("ProxyLoader active (wine=") + (underWine ? wineVer : "none") +
        ", manifest=" + WideToUtf8(manPath.wstring()) + ")");

    bedrockinjector::ModManifest manifest{};
    const bool loadedFile = bedrockinjector::LoadManifest(manPath, manifest);
    if (!loadedFile) {
        AppendProxyLog(logsDir, "WARN", "bedrock_mods.json not found/invalid; using default priority order (5 -> 10 -> 20)");
    }

    // Honor bedrock_mods.json across Windows & WineGDK/Steam Deck (CrossVendorUpscaler FSR/XeSS + vkd3d-proton DXR 1.1).
    // Optional emergency kill-switch: set BEDROCK_PROXY_DISABLE_VIBRANTPT=1 to skip VibrantPT.
    const bool disableVpt = EnvFlagIsOne(L"BEDROCK_PROXY_DISABLE_VIBRANTPT");
    uint32_t loadedCount = 0u;

    for (size_t i = 0u; i < manifest.mods.size(); ++i) {
        const auto& mod = manifest.mods[i];
        if (!mod.enabled) {
            AppendProxyLog(logsDir, "INFO", "Skip disabled mod: " + mod.name);
            continue;
        }
        if (disableVpt && mod.id == "vibrantpt") {
            AppendProxyLog(logsDir, "INFO", "BEDROCK_PROXY_DISABLE_VIBRANTPT=1: skipping VibrantPT");
            continue;
        }

        std::wstring relW = Utf8ToWide(mod.dllRelPath);
        for (wchar_t& ch : relW) {
            if (ch == L'/') ch = L'\\';
        }
        std::filesystem::path dllPath(relW);
        if (dllPath.is_relative()) {
            const std::filesystem::path primary = baseDir / dllPath;
            std::error_code fEc;
            if (std::filesystem::is_regular_file(primary, fEc)) {
                dllPath = primary;
            } else if (const auto fallback = baseDir / L"BedrockRuntime" / dllPath;
                       std::filesystem::is_regular_file(fallback, fEc)) {
                dllPath = fallback;
            } else {
                dllPath = primary;
            }
        }

        wchar_t fullBuf[MAX_PATH]{};
        const DWORD len = ::GetFullPathNameW(dllPath.c_str(), MAX_PATH, fullBuf, nullptr);
        if (len == 0u || len >= MAX_PATH || ::GetFileAttributesW(fullBuf) == INVALID_FILE_ATTRIBUTES) {
            AppendProxyLog(logsDir, "WARN", "Mod DLL missing, continuing: " + WideToUtf8(dllPath.wstring()));
            continue;
        }

        const std::wstring fileName = std::filesystem::path(fullBuf).filename().wstring();
        if (::GetModuleHandleW(fileName.c_str()) != nullptr) {
            AppendProxyLog(logsDir, "INFO", "Mod already loaded: " + WideToUtf8(fileName));
            ++loadedCount;
            continue;
        }

        HMODULE hMod = ::LoadLibraryExW(fullBuf, nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
        if (!hMod) {
            hMod = ::LoadLibraryW(fullBuf);
        }
        if (!hMod) {
            const DWORD err = ::GetLastError();
            char buf[256]{};
            std::snprintf(buf, sizeof(buf), "LoadLibrary failed for %s (priority=%d, err=%lu)",
                          WideToUtf8(fileName).c_str(), mod.priority, static_cast<unsigned long>(err));
            AppendProxyLog(logsDir, "ERROR", buf);
            continue;
        }

        ++loadedCount;
        char okBuf[256]{};
        std::snprintf(okBuf, sizeof(okBuf), "Loaded [priority=%d] %s @ %p",
                      mod.priority, WideToUtf8(fileName).c_str(), static_cast<void*>(hMod));
        AppendProxyLog(logsDir, "INFO", okBuf);

        // Allow priority-5 BedrockInjector.dll host runtime to register BedrockHostApiV1 before BedrockLOD loads
        if (i + 1u < manifest.mods.size()) {
            ::Sleep(120u);
        }
    }

    char doneBuf[128]{};
    std::snprintf(doneBuf, sizeof(doneBuf), "ProxyLoader finished: %u mod(s) loaded.", loadedCount);
    AppendProxyLog(logsDir, "INFO", doneBuf);
    return 0u;
}

} // namespace

// ============================================================================
// Exported version.dll Forwarding Wrappers (exact Win32 x64 ABI)
// ============================================================================
extern "C" {

BOOL WINAPI Proxy_GetFileVersionInfoA(LPCSTR lptstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    const auto& r = EnsureRealVersion();
    return r.pGetFileVersionInfoA ? r.pGetFileVersionInfoA(lptstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

DWORD WINAPI Proxy_GetFileVersionInfoByHandle(DWORD dwFlags, HANDLE hFile, LPVOID* lplpData, PDWORD pdwLen) {
    const auto& r = EnsureRealVersion();
    return r.pGetFileVersionInfoByHandle ? r.pGetFileVersionInfoByHandle(dwFlags, hFile, lplpData, pdwLen) : 0u;
}

BOOL WINAPI Proxy_GetFileVersionInfoExA(DWORD dwFlags, LPCSTR lpwstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    const auto& r = EnsureRealVersion();
    return r.pGetFileVersionInfoExA ? r.pGetFileVersionInfoExA(dwFlags, lpwstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

BOOL WINAPI Proxy_GetFileVersionInfoExW(DWORD dwFlags, LPCWSTR lpwstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    const auto& r = EnsureRealVersion();
    return r.pGetFileVersionInfoExW ? r.pGetFileVersionInfoExW(dwFlags, lpwstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

DWORD WINAPI Proxy_GetFileVersionInfoSizeA(LPCSTR lptstrFilename, LPDWORD lpdwHandle) {
    const auto& r = EnsureRealVersion();
    return r.pGetFileVersionInfoSizeA ? r.pGetFileVersionInfoSizeA(lptstrFilename, lpdwHandle) : 0u;
}

DWORD WINAPI Proxy_GetFileVersionInfoSizeExA(DWORD dwFlags, LPCSTR lpwstrFilename, LPDWORD lpdwHandle) {
    const auto& r = EnsureRealVersion();
    return r.pGetFileVersionInfoSizeExA ? r.pGetFileVersionInfoSizeExA(dwFlags, lpwstrFilename, lpdwHandle) : 0u;
}

DWORD WINAPI Proxy_GetFileVersionInfoSizeExW(DWORD dwFlags, LPCWSTR lpwstrFilename, LPDWORD lpdwHandle) {
    const auto& r = EnsureRealVersion();
    return r.pGetFileVersionInfoSizeExW ? r.pGetFileVersionInfoSizeExW(dwFlags, lpwstrFilename, lpdwHandle) : 0u;
}

DWORD WINAPI Proxy_GetFileVersionInfoSizeW(LPCWSTR lptstrFilename, LPDWORD lpdwHandle) {
    const auto& r = EnsureRealVersion();
    return r.pGetFileVersionInfoSizeW ? r.pGetFileVersionInfoSizeW(lptstrFilename, lpdwHandle) : 0u;
}

BOOL WINAPI Proxy_GetFileVersionInfoW(LPCWSTR lptstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    const auto& r = EnsureRealVersion();
    return r.pGetFileVersionInfoW ? r.pGetFileVersionInfoW(lptstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

DWORD WINAPI Proxy_VerFindFileA(DWORD uFlags, LPCSTR szFileName, LPCSTR szWinDir, LPCSTR szAppDir, LPSTR szCurDir, PUINT puCurDirLen, LPSTR szDestDir, PUINT puDestDirLen) {
    const auto& r = EnsureRealVersion();
    return r.pVerFindFileA ? r.pVerFindFileA(uFlags, szFileName, szWinDir, szAppDir, szCurDir, puCurDirLen, szDestDir, puDestDirLen) : 0u;
}

DWORD WINAPI Proxy_VerFindFileW(DWORD uFlags, LPCWSTR szFileName, LPCWSTR szWinDir, LPCWSTR szAppDir, LPWSTR szCurDir, PUINT puCurDirLen, LPWSTR szDestDir, PUINT puDestDirLen) {
    const auto& r = EnsureRealVersion();
    return r.pVerFindFileW ? r.pVerFindFileW(uFlags, szFileName, szWinDir, szAppDir, szCurDir, puCurDirLen, szDestDir, puDestDirLen) : 0u;
}

DWORD WINAPI Proxy_VerInstallFileA(DWORD uFlags, LPCSTR szSrcFileName, LPCSTR szDestFileName, LPCSTR szSrcDir, LPCSTR szDestDir, LPCSTR szCurDir, LPSTR szTmpFile, PUINT puTmpFileLen) {
    const auto& r = EnsureRealVersion();
    return r.pVerInstallFileA ? r.pVerInstallFileA(uFlags, szSrcFileName, szDestFileName, szSrcDir, szDestDir, szCurDir, szTmpFile, puTmpFileLen) : 0u;
}

DWORD WINAPI Proxy_VerInstallFileW(DWORD uFlags, LPCWSTR szSrcFileName, LPCWSTR szDestFileName, LPCWSTR szSrcDir, LPCWSTR szDestDir, LPCWSTR szCurDir, LPWSTR szTmpFile, PUINT puTmpFileLen) {
    const auto& r = EnsureRealVersion();
    return r.pVerInstallFileW ? r.pVerInstallFileW(uFlags, szSrcFileName, szDestFileName, szSrcDir, szDestDir, szCurDir, szTmpFile, puTmpFileLen) : 0u;
}

DWORD WINAPI Proxy_VerLanguageNameA(DWORD wLang, LPSTR szLang, DWORD cchLang) {
    const auto& r = EnsureRealVersion();
    return r.pVerLanguageNameA ? r.pVerLanguageNameA(wLang, szLang, cchLang) : 0u;
}

DWORD WINAPI Proxy_VerLanguageNameW(DWORD wLang, LPWSTR szLang, DWORD cchLang) {
    const auto& r = EnsureRealVersion();
    return r.pVerLanguageNameW ? r.pVerLanguageNameW(wLang, szLang, cchLang) : 0u;
}

BOOL WINAPI Proxy_VerQueryValueA(LPCVOID pBlock, LPCSTR lpSubBlock, LPVOID* lplpBuffer, PUINT puLen) {
    const auto& r = EnsureRealVersion();
    return r.pVerQueryValueA ? r.pVerQueryValueA(pBlock, lpSubBlock, lplpBuffer, puLen) : FALSE;
}

BOOL WINAPI Proxy_VerQueryValueW(LPCVOID pBlock, LPCWSTR lpSubBlock, LPVOID* lplpBuffer, PUINT puLen) {
    const auto& r = EnsureRealVersion();
    return r.pVerQueryValueW ? r.pVerQueryValueW(pBlock, lpSubBlock, lplpBuffer, puLen) : FALSE;
}

} // extern "C"

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ulReason, LPVOID /*lpReserved*/) {
    if (ulReason == DLL_PROCESS_ATTACH) {
        g_SelfModule = hModule;
        ::DisableThreadLibraryCalls(hModule);
        if (IsTargetMinecraftHost()) {
            HANDLE th = ::CreateThread(nullptr, 0u, &ProxyLoaderThread, hModule, 0u, nullptr);
            if (th != nullptr) ::CloseHandle(th);
        }
    }
    return TRUE;
}
