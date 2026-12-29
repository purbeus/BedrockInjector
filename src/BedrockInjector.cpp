#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>
#include <TlHelp32.h>
#include <objbase.h>
#include <shellapi.h>
#include <ShObjIdl.h>

#include "Manifest.h"

#include <chrono>
#include <cstdio>
#include <cwchar>
#include <filesystem>
#include <string>
#include <vector>

namespace bedrockinjector {
namespace {

constexpr wchar_t kMinecraftAumid[]  = L"Microsoft.MinecraftUWP_8wekyb3d8bbwe!Game";
constexpr wchar_t kFallbackExePath[] = L"C:\\XboxGames\\Minecraft for Windows\\Content\\Minecraft.Windows.exe";

const char* GetWineVersion() noexcept {
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (hNtdll == nullptr) return nullptr;
    using FnWineGetVersion = const char*(__cdecl*)();
    auto fn = reinterpret_cast<FnWineGetVersion>(GetProcAddress(hNtdll, "wine_get_version"));
    return fn ? fn() : nullptr;
}

bool IsRunningUnderWine() noexcept {
    return GetWineVersion() != nullptr;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

bool IsMinecraftProcessPid(DWORD pid) {
    if (pid == 0u) return false;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0u);
    if (snap == INVALID_HANDLE_VALUE) return false;

    bool match = false;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == pid && _wcsicmp(pe.szExeFile, L"Minecraft.Windows.exe") == 0) {
                match = true;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return match;
}

std::vector<DWORD> FindMinecraftPids() {
    std::vector<DWORD> pids;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0u);
    if (snap == INVALID_HANDLE_VALUE) return pids;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"Minecraft.Windows.exe") == 0) {
                pids.push_back(pe.th32ProcessID);
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pids;
}

bool ContainsPid(const std::vector<DWORD>& list, DWORD pid) {
    for (DWORD p : list) {
        if (p == pid) return true;
    }
    return false;
}

std::filesystem::path GetExeDir() {
    wchar_t exePath[MAX_PATH]{};
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    return std::filesystem::path(exePath).parent_path();
}

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

void AppendInjectorLog(const std::filesystem::path& logsDir, const char* level, const std::string& msg) {
    std::error_code ec;
    std::filesystem::create_directories(logsDir, ec);
    const auto logPath = logsDir / L"bedrockinjector.log";
    HANDLE hFile = CreateFileW(logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return;
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char hdr[96]{};
    const int n = std::snprintf(hdr, sizeof(hdr), "[%02u:%02u:%02u.%03u] [INJECTOR] [%s] ",
                                st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
                                level ? level : "INFO");
    DWORD wr = 0u;
    if (n > 0) WriteFile(hFile, hdr, static_cast<DWORD>(n), &wr, nullptr);
    if (!msg.empty()) WriteFile(hFile, msg.data(), static_cast<DWORD>(msg.size()), &wr, nullptr);
    WriteFile(hFile, "\r\n", 2u, &wr, nullptr);
    CloseHandle(hFile);
}

void MaybeRotateLogForStandaloneCli(const std::filesystem::path& logsDir) {
    std::error_code ec;
    std::filesystem::create_directories(logsDir, ec);
    const auto logPath = logsDir / L"bedrockinjector.log";
    bool freshFromLauncher = false;
    if (std::filesystem::is_regular_file(logPath, ec)) {
        const auto age = std::filesystem::file_time_type::clock::now() - std::filesystem::last_write_time(logPath, ec);
        if (!ec && age < std::chrono::seconds(5)) freshFromLauncher = true;
    }
    if (!freshFromLauncher) {
        const auto truncFile = [](const std::filesystem::path& p) {
            HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        };
        truncFile(logPath);
        truncFile(logsDir / L"vibrantpt_calibration.log");
        std::filesystem::remove(logsDir / L"bedrockinjector_crash.log", ec);
        std::filesystem::remove(logsDir / L"vibrantpt_crash.log", ec);
        std::filesystem::remove(logsDir / L"bedrocklod_crash.log", ec);
        std::filesystem::remove(logsDir / L"bedrockinjector_host.log", ec);
        std::filesystem::remove(logsDir / L"bedrocklod.log", ec);
        std::filesystem::remove(logsDir / L"vibrantpt_standalone.log", ec);
    }
}

int InjectSingleDll(HANDLE hProc, LPTHREAD_START_ROUTINE loadLibW, const std::wstring& fullDllPath) {
    std::wprintf(L"[BedrockInjector] Injecting: %s\n", fullDllPath.c_str());

    const size_t bytes = (fullDllPath.size() + 1u) * sizeof(wchar_t);
    void* remoteBuf = VirtualAllocEx(hProc, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remoteBuf == nullptr) {
        std::fwprintf(stderr, L"[BedrockInjector] VirtualAllocEx failed for %s (err=%lu)\n", fullDllPath.c_str(), GetLastError());
        return 4;
    }

    if (!WriteProcessMemory(hProc, remoteBuf, fullDllPath.c_str(), bytes, nullptr)) {
        std::fwprintf(stderr, L"[BedrockInjector] WriteProcessMemory failed for %s (err=%lu)\n", fullDllPath.c_str(), GetLastError());
        VirtualFreeEx(hProc, remoteBuf, 0u, MEM_RELEASE);
        return 5;
    }

    HANDLE hThread = CreateRemoteThread(hProc, nullptr, 0u, loadLibW, remoteBuf, 0u, nullptr);
    if (hThread == nullptr) {
        std::fwprintf(stderr, L"[BedrockInjector] CreateRemoteThread failed for %s (err=%lu)\n", fullDllPath.c_str(), GetLastError());
        VirtualFreeEx(hProc, remoteBuf, 0u, MEM_RELEASE);
        return 7;
    }

    const DWORD waitRes = WaitForSingleObject(hThread, 20000u);
    DWORD exitCode = 0u;
    GetExitCodeThread(hThread, &exitCode);
    CloseHandle(hThread);

    if (waitRes == WAIT_OBJECT_0) {
        VirtualFreeEx(hProc, remoteBuf, 0u, MEM_RELEASE);
    }

    if (waitRes != WAIT_OBJECT_0) {
        std::fwprintf(stderr, L"[BedrockInjector] Remote LoadLibraryW timed out for %s (waitRes=%lu)\n", fullDllPath.c_str(), waitRes);
        return 8;
    }
    if (exitCode == 0u) {
        if (IsRunningUnderWine()) {
            std::fwprintf(stderr, L"[BedrockInjector] Remote LoadLibraryW returned NULL for %s (running under WineGDK; check logs\\ or use version.dll proxy loader)\n", fullDllPath.c_str());
        } else {
            std::fwprintf(stderr, L"[BedrockInjector] Remote LoadLibraryW returned NULL for %s (check AppContainer ACLs & logs\\)\n", fullDllPath.c_str());
        }
        return 9;
    }

    std::wprintf(L"[BedrockInjector] Loaded %s (remote HMODULE low32=0x%08lX)\n", fullDllPath.c_str(), exitCode);
    return 0;
}

void PrintUsage() {
    std::wprintf(
        L"BedrockInjector - Multi-Mod Native Injector for Minecraft Bedrock\n"
        L"Usage:\n"
        L"  BedrockInjector.exe [--launch] [--wait] [--nowait] [--timeout <sec>] [--manifest <bedrock_mods.json>] [--dll <path>]...\n"
    );
}

} // namespace
} // namespace bedrockinjector

int wmain(int argc, wchar_t** argv) {
    using namespace bedrockinjector;

    bool waitMode   = false;
    bool nowaitMode = false;
    bool launchMode = false;
    uint32_t timeoutSec = 0u;
    std::wstring manifestArg;
    std::vector<std::wstring> explicitDlls;

    for (int i = 1; i < argc; ++i) {
        if (std::wcscmp(argv[i], L"--wait") == 0) {
            waitMode = true;
        } else if (std::wcscmp(argv[i], L"--nowait") == 0) {
            nowaitMode = true;
        } else if (std::wcscmp(argv[i], L"--launch") == 0) {
            launchMode = true;
            waitMode   = true;
        } else if (std::wcscmp(argv[i], L"--timeout") == 0 && i + 1 < argc) {
            const unsigned long parsed = std::wcstoul(argv[++i], nullptr, 10);
            if (parsed >= 5ul && parsed <= 600ul) timeoutSec = static_cast<uint32_t>(parsed);
        } else if (std::wcscmp(argv[i], L"--help") == 0 || std::wcscmp(argv[i], L"-h") == 0) {
            PrintUsage();
            return 0;
        } else if (std::wcscmp(argv[i], L"--manifest") == 0 && i + 1 < argc) {
            manifestArg = argv[++i];
        } else if (std::wcscmp(argv[i], L"--dll") == 0 && i + 1 < argc) {
            explicitDlls.push_back(argv[++i]);
        } else if (argv[i][0] != L'-') {
            explicitDlls.push_back(argv[i]);
        } else {
            std::fwprintf(stderr, L"[BedrockInjector] Unknown argument: %s\n", argv[i]);
            PrintUsage();
            return 1;
        }
    }

    const std::filesystem::path exeDir = GetExeDir();
    const std::filesystem::path logsDir = exeDir / L"logs";
    if (launchMode) {
        MaybeRotateLogForStandaloneCli(logsDir);
    }
    std::vector<std::wstring> resolvedDlls;

    auto resolveAndPush = [&](const std::filesystem::path& p) -> bool {
        wchar_t fullBuf[MAX_PATH]{};
        const DWORD len = GetFullPathNameW(p.c_str(), MAX_PATH, fullBuf, nullptr);
        if (len == 0u || len >= MAX_PATH) {
            std::fwprintf(stderr, L"[BedrockInjector] Failed to resolve DLL path: %s\n", p.c_str());
            return false;
        }
        if (GetFileAttributesW(fullBuf) == INVALID_FILE_ATTRIBUTES) {
            std::fwprintf(stderr, L"[BedrockInjector] DLL not found: %s\n", fullBuf);
            return false;
        }
        resolvedDlls.emplace_back(fullBuf);
        return true;
    };

    const bool runningUnderWine = IsRunningUnderWine();
    if (runningUnderWine) {
        const char* wv = GetWineVersion();
        std::wprintf(L"[BedrockInjector] WineGDK detected (wine %S): skipping UWP AppContainer ACL/activation checks.\n",
                     wv ? wv : "unknown");
        AppendInjectorLog(logsDir, "INFO", std::string("WineGDK detected (wine ") + (wv ? wv : "unknown") + "); skipping UWP AppContainer checks");
    }

    if (!explicitDlls.empty()) {
        for (const auto& d : explicitDlls) {
            if (!resolveAndPush(std::filesystem::path(d))) return 1;
        }
    } else {
        std::filesystem::path manPath = manifestArg.empty() ? (exeDir / L"bedrock_mods.json") : std::filesystem::path(manifestArg);
        ModManifest manifest{};
        if (!LoadManifest(manPath, manifest)) {
            std::wprintf(L"[BedrockInjector] Manifest %s not found/invalid; using default layout.\n", manPath.c_str());
        }
        const std::filesystem::path baseDir = manPath.has_parent_path() ? manPath.parent_path() : exeDir;
        for (const auto& mod : manifest.mods) {
            if (!mod.enabled) {
                std::wprintf(L"[BedrockInjector] Skipping disabled mod: %S\n", mod.name.c_str());
                continue;
            }
            std::filesystem::path dllPath = std::filesystem::path(Utf8ToWide(mod.dllRelPath));
            if (dllPath.is_relative()) dllPath = baseDir / dllPath;
            if (!resolveAndPush(dllPath)) {
                if (runningUnderWine) {
                    std::wprintf(L"[BedrockInjector] WineGDK: skipping absent optional mod '%S' (%s).\n",
                                 mod.name.c_str(), dllPath.c_str());
                    continue;
                }
                return 1;
            }
        }
    }

    if (resolvedDlls.empty()) {
        std::fwprintf(stderr, L"[BedrockInjector] No enabled DLLs to inject.\n");
        return 1;
    }

    DWORD targetPid = 0u;
    if (launchMode || (waitMode && !nowaitMode)) {
        const std::vector<DWORD> initialPids = FindMinecraftPids();
        if (launchMode) {
            bool launched = false;
            DWORD launchedPid = 0u;

            if (runningUnderWine) {
                // WineGDK / BedrockOnLinux: skip UWP IApplicationActivationManager & shell:AppsFolder cleanly;
                // launch Minecraft.Windows.exe directly via CreateProcessW if found.
                std::vector<std::filesystem::path> wineExeCands;
                wchar_t envExe[MAX_PATH]{};
                if (GetEnvironmentVariableW(L"BEDROCK_EXE_PATH", envExe, MAX_PATH) > 0u) {
                    wineExeCands.emplace_back(envExe);
                }
                wineExeCands.push_back(exeDir / L"Minecraft.Windows.exe");
                if (exeDir.has_parent_path()) {
                    wineExeCands.push_back(exeDir.parent_path() / L"Minecraft.Windows.exe");
                }
                wineExeCands.emplace_back(kFallbackExePath);

                for (const auto& cand : wineExeCands) {
                    if (GetFileAttributesW(cand.c_str()) == INVALID_FILE_ATTRIBUTES) continue;
                    STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
                    const std::wstring workDir = cand.parent_path().wstring();
                    if (CreateProcessW(cand.c_str(), nullptr, nullptr, nullptr, FALSE, 0, nullptr,
                                       workDir.empty() ? nullptr : workDir.c_str(), &si, &pi)) {
                        launched = true;
                        launchedPid = pi.dwProcessId;
                        CloseHandle(pi.hThread);
                        CloseHandle(pi.hProcess);
                        std::wprintf(L"[BedrockInjector] WineGDK launch succeeded via CreateProcessW: %s (pid=%lu)\n",
                                     cand.c_str(), launchedPid);
                        break;
                    }
                }
                if (!launched) {
                    std::fwprintf(stderr,
                        L"[BedrockInjector] WineGDK: Minecraft.Windows.exe not found for --launch. "
                        L"Set BEDROCK_EXE_PATH, use --wait, or deploy version.dll proxy loader (WINEDLLOVERRIDES=\"version=n,b\").\n");
                    return 10;
                }
            } else {
                const HRESULT comHr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
                const bool comInitOk = SUCCEEDED(comHr);
                std::wprintf(L"[BedrockInjector] Launching Minecraft for Windows (AUMID=%s)...\n", kMinecraftAumid);

                IApplicationActivationManager* pAam = nullptr;
                HRESULT hr = CoCreateInstance(
                    CLSID_ApplicationActivationManager, nullptr, CLSCTX_INPROC_SERVER,
                    IID_IApplicationActivationManager, reinterpret_cast<void**>(&pAam)
                );
                if (SUCCEEDED(hr) && pAam != nullptr) {
                    hr = pAam->ActivateApplication(kMinecraftAumid, nullptr, AO_NONE, &launchedPid);
                    pAam->Release();
                    if (SUCCEEDED(hr)) {
                        launched = true;
                        std::wprintf(L"[BedrockInjector] Launch succeeded via ActivateApplication (pid=%lu)\n", launchedPid);
                    } else {
                        std::fwprintf(stderr, L"[BedrockInjector] ActivateApplication failed (hr=0x%08lX), trying explorer.exe...\n", hr);
                    }
                }

                if (!launched) {
                    const std::wstring appsFolderArg = std::wstring(L"shell:AppsFolder\\") + kMinecraftAumid;
                    HINSTANCE shRes = ShellExecuteW(nullptr, L"open", L"explorer.exe", appsFolderArg.c_str(), nullptr, SW_SHOWNORMAL);
                    if (reinterpret_cast<INT_PTR>(shRes) > 32) {
                        launched = true;
                        std::wprintf(L"[BedrockInjector] Launch succeeded via explorer.exe shell:AppsFolder\n");
                    }
                }

                if (!launched && GetFileAttributesW(kFallbackExePath) != INVALID_FILE_ATTRIBUTES) {
                    STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
                    if (CreateProcessW(kFallbackExePath, nullptr, nullptr, nullptr, FALSE, 0, nullptr,
                                       L"C:\\XboxGames\\Minecraft for Windows\\Content", &si, &pi)) {
                        launched = true;
                        launchedPid = pi.dwProcessId;
                        CloseHandle(pi.hThread);
                        CloseHandle(pi.hProcess);
                        std::wprintf(L"[BedrockInjector] Launch succeeded via CreateProcessW (pid=%lu)\n", launchedPid);
                    }
                }

                if (comInitOk) CoUninitialize();
                if (!launched) {
                    std::fwprintf(stderr, L"[BedrockInjector] All launch methods failed for AUMID=%s\n", kMinecraftAumid);
                    return 10;
                }
            }
            if (launchedPid != 0u && IsMinecraftProcessPid(launchedPid)) {
                targetPid = launchedPid;
            }
        }

        const ULONGLONG waitLimitMs = static_cast<ULONGLONG>(timeoutSec > 0u ? timeoutSec : (launchMode ? 60u : 120u)) * 1000ull;
        const ULONGLONG waitStartMs = GetTickCount64();
        if (targetPid == 0u) {
            std::wprintf(L"[BedrockInjector] Waiting for Minecraft.Windows.exe (initial=%zu, timeout=%llus)...\n",
                         initialPids.size(), static_cast<unsigned long long>(waitLimitMs / 1000ull));
        }
        while (targetPid == 0u) {
            const std::vector<DWORD> curPids = FindMinecraftPids();
            for (DWORD p : curPids) {
                if (!ContainsPid(initialPids, p)) { targetPid = p; break; }
            }
            if (targetPid == 0u && initialPids.empty() && !curPids.empty()) {
                targetPid = curPids.front();
                break;
            }
            if (targetPid == 0u) {
                if ((GetTickCount64() - waitStartMs) >= waitLimitMs) {
                    std::fwprintf(stderr, L"[BedrockInjector] Timed out waiting for Minecraft.Windows.exe after %llus.\n",
                                  static_cast<unsigned long long>(waitLimitMs / 1000ull));
                    AppendInjectorLog(logsDir, "ERROR", "Timed out waiting for Minecraft.Windows.exe");
                    return 11;
                }
                Sleep(15u);
            }
        }
    } else {
        const std::vector<DWORD> curPids = FindMinecraftPids();
        if (curPids.empty()) {
            std::fwprintf(stderr, L"[BedrockInjector] Minecraft.Windows.exe is not running (pass --wait or --launch).\n");
            return 2;
        }
        targetPid = curPids.front();
    }

    std::wprintf(L"[BedrockInjector] Target PID=%lu, injecting %zu mod(s) in deterministic order...\n",
                 targetPid, resolvedDlls.size());
    {
        char buf[160]{};
        std::snprintf(buf, sizeof(buf), "Target Minecraft.Windows.exe PID=%lu, injecting %zu DLL(s)",
                      static_cast<unsigned long>(targetPid), resolvedDlls.size());
        AppendInjectorLog(logsDir, "INFO", buf);
    }

    HANDLE hProc = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE, targetPid
    );
    if (hProc == nullptr) {
        const DWORD err = GetLastError();
        std::fwprintf(stderr, L"[BedrockInjector] OpenProcess failed (err=%lu).%s\n",
                      err, (err == ERROR_ACCESS_DENIED) ? L" Try running as Administrator." : L"");
        return 3;
    }

    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    auto loadLibW = reinterpret_cast<LPTHREAD_START_ROUTINE>(GetProcAddress(hKernel32, "LoadLibraryW"));
    if (loadLibW == nullptr) {
        std::fwprintf(stderr, L"[BedrockInjector] Failed to resolve LoadLibraryW\n");
        CloseHandle(hProc);
        return 6;
    }

    int finalRc = 0;
    for (size_t i = 0u; i < resolvedDlls.size(); ++i) {
        const int rc = InjectSingleDll(hProc, loadLibW, resolvedDlls[i]);
        {
            const std::string dllUtf8 = WideToUtf8(std::filesystem::path(resolvedDlls[i]).filename().wstring());
            char buf[256]{};
            std::snprintf(buf, sizeof(buf), "Inject [%zu/%zu] %s -> %s (rc=%d)",
                          i + 1u, resolvedDlls.size(), dllUtf8.c_str(), (rc == 0 ? "OK" : "FAIL"), rc);
            AppendInjectorLog(logsDir, rc == 0 ? "INFO" : "ERROR", buf);
        }
        if (rc != 0) {
            finalRc = rc;
            break;
        }
        // Brief handoff delay between sequential DLLs so VibrantPT's init thread registers interop cleanly
        if (i + 1u < resolvedDlls.size()) {
            Sleep(120u);
        }
    }

    CloseHandle(hProc);
    if (finalRc == 0) {
        std::wprintf(L"[BedrockInjector] All %zu mod(s) injected successfully.\n", resolvedDlls.size());
    }
    return finalRc;
}
