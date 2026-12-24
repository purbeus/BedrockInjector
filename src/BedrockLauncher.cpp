// BedrockLauncher - Shared Native Win32 Multi-Mod Launcher for VibrantPT & BedrockLOD
// Zero external runtime dependencies: standard Windows system DLLs only.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>
#include <AclAPI.h>
#include <CommCtrl.h>
#include <sddl.h>
#include <shellapi.h>

#include "Manifest.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace bedrockinjector {
namespace {

constexpr int kIdChkVibrantPt   = 101;
constexpr int kIdChkBedrockLod  = 102;
constexpr int kIdComboPack      = 103;
constexpr int kIdComboLodDist   = 104;
constexpr int kIdChkLodShadows  = 105;
constexpr int kIdBtnLaunch      = 110;
constexpr int kIdBtnFixAcl      = 111;
constexpr int kIdBtnRescan      = 113;
constexpr int kIdBtnPacks       = 114;
constexpr int kIdBtnLogs        = 115;
constexpr int kIdBtnSeeder      = 116;
constexpr int kIdBtnCache       = 117;

constexpr int kIdLblPeStatus    = 201;
constexpr int kIdLblAclStatus   = 202;
constexpr int kIdLblPackDesc    = 203;
constexpr int kIdLblStatus      = 204;

struct PackEntry {
    std::string id;
    std::string name;
    std::string version;
    std::string author;
    std::string description;
    bool        texelLocked = false;
};

struct LodDistPreset {
    const wchar_t* label;
    int            chunks; // 0 = Auto / 4GB Laptop
};

constexpr LodDistPreset kLodDistPresets[] = {
    { L"Auto / 4GB Laptop (96-128ch)", 0   },
    { L"96 Chunks (1.5 km)",           96  },
    { L"128 Chunks (2.0 km)",          128 },
    { L"256 Chunks (4.1 km)",          256 },
    { L"512 Chunks (8.2 km)",          512 },
};

struct LauncherState {
    std::filesystem::path  rootDir;
    std::filesystem::path  logsDir;
    std::filesystem::path  lodCacheDir;
    std::filesystem::path  manifestPath;
    std::filesystem::path  vptDir;
    std::filesystem::path  vptPacksDir;
    std::filesystem::path  vptSettingsPath;
    std::filesystem::path  lodDir;
    std::filesystem::path  lodSettingsPath;

    ModManifest            manifest;
    bool                   enableVibrantPt = true;
    bool                   enableBedrockLod = true;

    std::vector<PackEntry> packs;
    std::string            activePackId = "dithertracer";

    int                    lodDistPresetIdx   = 0;
    bool                   lodDistantShadows  = true;

    std::wstring           peStatusText;
    bool                   aclOk = false;

    HWND                   hwnd      = nullptr;
    HFONT                  fontTitle = nullptr;
    HFONT                  fontBold  = nullptr;
    HFONT                  fontUi    = nullptr;
};

LauncherState g_State;

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

bool ReadPeKeyFromFile(const std::filesystem::path& exePath, std::string& outKey) {
    std::ifstream f(exePath, std::ios::binary);
    if (!f.is_open()) return false;
    IMAGE_DOS_HEADER dos{};
    f.read(reinterpret_cast<char*>(&dos), sizeof(dos));
    if (!f || dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    f.seekg(dos.e_lfanew, std::ios::beg);
    IMAGE_NT_HEADERS64 nt{};
    f.read(reinterpret_cast<char*>(&nt), sizeof(nt));
    if (!f || nt.Signature != IMAGE_NT_SIGNATURE) return false;
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%08X_%08X",
        static_cast<unsigned>(nt.FileHeader.TimeDateStamp),
        static_cast<unsigned>(nt.OptionalHeader.SizeOfImage));
    outKey = buf;
    return true;
}

struct BedrockDetectInfo {
    std::string           peKey;
    std::string           fileVersion;
    std::filesystem::path exePath;
};

BedrockDetectInfo DetectBedrockInfo() {
    BedrockDetectInfo info{};
    std::error_code ec;
    const std::string discTxt = ReadUtf8File(g_State.logsDir / L"vibrantpt_discovered_offsets.json");
    std::string livePeKey;
    if (!discTxt.empty() && ExtractJsonStringField(discTxt, "peKey", livePeKey) && !livePeKey.empty()) {
        info.peKey = livePeKey;
    }

    std::vector<std::pair<std::string, std::filesystem::path>> cands;
    const std::filesystem::path wa(L"C:\\Program Files\\WindowsApps");
    if (std::filesystem::is_directory(wa, ec)) {
        for (const auto& e : std::filesystem::directory_iterator(wa, ec)) {
            const std::wstring fn = e.path().filename().wstring();
            if (fn.rfind(L"Microsoft.MinecraftUWP_", 0) == 0) {
                const auto exe = e.path() / L"Minecraft.Windows.exe";
                if (std::filesystem::is_regular_file(exe, ec)) {
                    std::string ver;
                    const size_t p1 = fn.find(L'_');
                    const size_t p2 = (p1 != std::wstring::npos) ? fn.find(L'_', p1 + 1u) : std::wstring::npos;
                    if (p1 != std::wstring::npos && p2 != std::wstring::npos && p2 > p1 + 1u) {
                        for (size_t k = p1 + 1u; k < p2; ++k) ver.push_back(static_cast<char>(fn[k]));
                    }
                    cands.emplace_back(ver, exe);
                }
            }
        }
    }
    std::sort(cands.begin(), cands.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
    const std::filesystem::path xb(L"C:\\XboxGames\\Minecraft for Windows\\Content\\Minecraft.Windows.exe");
    if (std::filesystem::is_regular_file(xb, ec)) cands.emplace_back("", xb);

    for (const auto& [ver, exe] : cands) {
        std::string fileKey;
        if (ReadPeKeyFromFile(exe, fileKey)) {
            if (!livePeKey.empty() && fileKey == livePeKey) {
                info.peKey       = fileKey;
                info.fileVersion = ver.empty() ? "auto" : ver;
                info.exePath     = exe;
                return info;
            }
            if (info.exePath.empty()) {
                info.exePath = exe;
                if (info.fileVersion.empty()) info.fileVersion = ver;
                if (info.peKey.empty()) info.peKey = fileKey;
            }
        } else if (info.fileVersion.empty() && !ver.empty()) {
            info.fileVersion = ver;
        }
    }
    if (info.fileVersion.empty()) info.fileVersion = "auto";
    return info;
}

bool CheckAppContainerAcl(const std::filesystem::path& dirPath) {
    PSID acSid = nullptr;
    if (!ConvertStringSidToSidW(L"S-1-15-2-1", &acSid) || acSid == nullptr) return false;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    bool found = false;
    if (GetNamedSecurityInfoW(dirPath.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              nullptr, nullptr, &dacl, nullptr, &sd) == ERROR_SUCCESS && dacl != nullptr) {
        for (DWORD i = 0; i < dacl->AceCount; ++i) {
            void* acePtr = nullptr;
            if (GetAce(dacl, i, &acePtr) && acePtr != nullptr) {
                auto* hdr = static_cast<ACE_HEADER*>(acePtr);
                if (hdr->AceType == ACCESS_ALLOWED_ACE_TYPE) {
                    auto* allow = static_cast<ACCESS_ALLOWED_ACE*>(acePtr);
                    if (EqualSid(&allow->SidStart, acSid)) { found = true; break; }
                }
            }
        }
    }
    if (sd != nullptr) LocalFree(sd);
    LocalFree(acSid);
    return found;
}

bool RunIcaclsDirect(const std::filesystem::path& dir, const wchar_t* grantArg) noexcept {
    wchar_t sysDir[MAX_PATH]{};
    const UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (n == 0u || n >= MAX_PATH - 16u) return false;
    const std::wstring icaclsExe = std::wstring(sysDir, n) + L"\\icacls.exe";
    std::wstring cmd = L"\"" + icaclsExe + L"\" \"" + dir.wstring() + L"\" /grant \"" + grantArg + L"\" /T /Q";
    STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
    if (!CreateProcessW(icaclsExe.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return false;
    WaitForSingleObject(pi.hProcess, 15000u);
    DWORD ec = 1u; GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return ec == 0u;
}

void RunFixPermissionsElevated() {
    wchar_t selfExe[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(nullptr, selfExe, MAX_PATH);
    if (len == 0u || len >= MAX_PATH) return;
    SHELLEXECUTEINFOW sei{};
    sei.cbSize       = sizeof(sei);
    sei.fMask        = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb       = L"runas";
    sei.lpFile       = selfExe;
    sei.lpParameters = L"--fix-acls";
    sei.nShow        = SW_HIDE;
    if (ShellExecuteExW(&sei) && sei.hProcess != nullptr) {
        WaitForSingleObject(sei.hProcess, 20000u);
        CloseHandle(sei.hProcess);
    }
}

void UpsertJsonKey(std::string& txt, const std::string& key, const std::string& rawVal) {
    if (txt.empty()) {
        txt = "{\n  \"" + key + "\": " + rawVal + "\n}\n";
        return;
    }
    const std::string needle = "\"" + key + "\"";
    size_t pos = txt.find(needle);
    if (pos != std::string::npos) {
        size_t col = txt.find(':', pos + needle.size());
        if (col != std::string::npos) {
            size_t end = txt.find_first_of(",\r\n}", col + 1u);
            if (end != std::string::npos) {
                txt.replace(col + 1u, end - (col + 1u), " " + rawVal);
                return;
            }
        }
    }
    size_t closeBrace = txt.rfind('}');
    if (closeBrace != std::string::npos) {
        size_t prevNonWs = closeBrace;
        while (prevNonWs > 0u && (txt[prevNonWs - 1u] == ' ' || txt[prevNonWs - 1u] == '\t' ||
                                  txt[prevNonWs - 1u] == '\r' || txt[prevNonWs - 1u] == '\n')) {
            --prevNonWs;
        }
        const bool needComma = (prevNonWs > 0u && txt[prevNonWs - 1u] != '{' && txt[prevNonWs - 1u] != ',');
        const std::string insertion = (needComma ? ",\n" : "\n") + std::string("  \"") + key + "\": " + rawVal + "\n";
        txt.replace(prevNonWs, closeBrace - prevNonWs, insertion);
    }
}

void PersistManifestFromUi() {
    const bool anyModEnabled = g_State.enableVibrantPt || g_State.enableBedrockLod;
    bool hasHostEntry = false;
    for (auto& m : g_State.manifest.mods) {
        if (m.id == "bedrockinjector_host") {
            m.enabled  = anyModEnabled;
            m.priority = 5;
            hasHostEntry = true;
        }
        if (m.id == "vibrantpt")  m.enabled = g_State.enableVibrantPt;
        if (m.id == "bedrocklod") m.enabled = g_State.enableBedrockLod;
    }
    if (!hasHostEntry) {
        g_State.manifest.mods.insert(g_State.manifest.mods.begin(), ModManifestEntry{
            "bedrockinjector_host",
            "BedrockInjector Host Runtime",
            "BedrockInjector.dll",
            "offsets.json",
            "bedrockinjector.log",
            anyModEnabled,
            5
        });
    }
    SaveManifest(g_State.manifestPath, g_State.manifest);
}

void PersistActivePack(const PackEntry& pack) {
    std::string txt = ReadUtf8File(g_State.vptSettingsPath);
    UpsertJsonKey(txt, "activeStylePack", "\"" + EscapeJsonString(pack.id) + "\"");
    UpsertJsonKey(txt, "renderType", pack.texelLocked ? "0" : "1");
    WriteUtf8File(g_State.vptSettingsPath, txt);
}

void PersistBedrockLodSettings() {
    std::string txt = ReadUtf8File(g_State.lodSettingsPath);
    const int idx = std::clamp(g_State.lodDistPresetIdx, 0, static_cast<int>(std::size(kLodDistPresets)) - 1);
    UpsertJsonKey(txt, "lodRenderDistanceChunks", std::to_string(kLodDistPresets[idx].chunks));
    UpsertJsonKey(txt, "enableDistantShadows", g_State.lodDistantShadows ? "true" : "false");
    WriteUtf8File(g_State.lodSettingsPath, txt);
}

void ScanState() {
    std::error_code ec;
    std::filesystem::create_directories(g_State.logsDir, ec);
    std::filesystem::create_directories(g_State.lodCacheDir, ec);

    if (!LoadManifest(g_State.manifestPath, g_State.manifest)) {
        SaveManifest(g_State.manifestPath, g_State.manifest);
    }
    for (const auto& m : g_State.manifest.mods) {
        if (m.id == "vibrantpt")  g_State.enableVibrantPt  = m.enabled;
        if (m.id == "bedrocklod") g_State.enableBedrockLod = m.enabled;
    }

    // Scan VibrantPT Style Packs
    g_State.packs.clear();
    g_State.packs.push_back(PackEntry{
        "vibrantpt_core",
        "VibrantPT (Pure PT — No Style Pack)",
        "1.3-dev",
        "VibrantPT",
        "Pure physically based DXR 1.1 path tracing.",
        false
    });
    if (std::filesystem::is_directory(g_State.vptPacksDir, ec)) {
        std::vector<PackEntry> found;
        for (const auto& e : std::filesystem::directory_iterator(g_State.vptPacksDir, ec)) {
            if (!e.is_directory(ec)) continue;
            const auto jp = e.path() / L"pack.json";
            if (!std::filesystem::is_regular_file(jp, ec)) continue;
            const std::string txt = ReadUtf8File(jp);
            PackEntry pe{};
            pe.id = e.path().filename().string();
            ExtractJsonStringField(txt, "id", pe.id);
            pe.name = pe.id;
            ExtractJsonStringField(txt, "name", pe.name);
            ExtractJsonStringField(txt, "version", pe.version);
            ExtractJsonStringField(txt, "author", pe.author);
            ExtractJsonStringField(txt, "description", pe.description);
            ExtractJsonBoolField(txt, "texelLocked", pe.texelLocked);
            found.push_back(std::move(pe));
        }
        std::sort(found.begin(), found.end(), [](const PackEntry& a, const PackEntry& b) {
            if (a.id == "dithertracer" && b.id != "dithertracer") return true;
            if (b.id == "dithertracer" && a.id != "dithertracer") return false;
            return a.name < b.name;
        });
        for (auto& f : found) g_State.packs.push_back(std::move(f));
    }

    const std::string vptTxt = ReadUtf8File(g_State.vptSettingsPath);
    if (!ExtractJsonStringField(vptTxt, "activeStylePack", g_State.activePackId)) {
        g_State.activePackId = "dithertracer";
    }

    // Read BedrockLOD Quick Controls
    const std::string lodTxt = ReadUtf8File(g_State.lodSettingsPath);
    int savedChunks = 0;
    if (ExtractJsonIntField(lodTxt, "lodRenderDistanceChunks", savedChunks)) {
        g_State.lodDistPresetIdx = 0;
        for (int i = 0; i < static_cast<int>(std::size(kLodDistPresets)); ++i) {
            if (kLodDistPresets[i].chunks == savedChunks) { g_State.lodDistPresetIdx = i; break; }
        }
    }
    ExtractJsonBoolField(lodTxt, "enableDistantShadows", g_State.lodDistantShadows);

    // Per-Mod PE & Offset validation
    const BedrockDetectInfo det = DetectBedrockInfo();
    if (det.peKey.empty()) {
        g_State.peStatusText = L"Bedrock PE: Minecraft Bedrock not detected";
    } else {
        auto checkOff = [&](const std::filesystem::path& offPath) -> std::wstring {
            if (!std::filesystem::is_regular_file(offPath, ec)) return L"Missing";
            const std::string offTxt = ReadUtf8File(offPath);
            if (offTxt.find("\"" + det.peKey + "\"") != std::string::npos) return L"OK";
            const std::string cacheTxt = ReadUtf8File(g_State.logsDir / L"offsets_cache.json");
            if (cacheTxt.find("\"" + det.peKey + "\"") != std::string::npos) return L"Cached";
            return L"Auto-AOB";
        };
        const std::wstring vptSt = checkOff(g_State.vptDir / L"offsets.json");
        const std::wstring lodSt = checkOff(g_State.lodDir / L"offsets.json");
        g_State.peStatusText = L"PE " + Utf8ToWide(det.peKey) + L" | VibrantPT: " + vptSt + L" | BedrockLOD: " + lodSt;
    }

    g_State.aclOk = CheckAppContainerAcl(g_State.rootDir) &&
                    CheckAppContainerAcl(g_State.logsDir) &&
                    CheckAppContainerAcl(g_State.lodCacheDir);
}

void AppendUnifiedLog(const std::filesystem::path& logsDir, const char* tag, const char* level, const std::string& msg) {
    const auto logPath = logsDir / L"bedrockinjector.log";
    HANDLE hFile = CreateFileW(logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return;
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char hdr[96]{};
    const int n = std::snprintf(hdr, sizeof(hdr), "[%02u:%02u:%02u.%03u] [%s] [%s] ",
                                st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
                                tag ? tag : "LAUNCHER", level ? level : "INFO");
    DWORD wr = 0u;
    if (n > 0) WriteFile(hFile, hdr, static_cast<DWORD>(n), &wr, nullptr);
    if (!msg.empty()) WriteFile(hFile, msg.data(), static_cast<DWORD>(msg.size()), &wr, nullptr);
    WriteFile(hFile, "\r\n", 2u, &wr, nullptr);
    CloseHandle(hFile);
}

void ResetUnifiedLogs(const std::filesystem::path& logsDir) {
    std::error_code ec;
    const auto truncFile = [](const std::filesystem::path& p) {
        HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    };
    truncFile(logsDir / L"bedrockinjector.log");
    truncFile(logsDir / L"vibrantpt_calibration.log");
    std::filesystem::remove(logsDir / L"bedrockinjector_crash.log", ec);
    std::filesystem::remove(logsDir / L"vibrantpt_crash.log", ec);
    std::filesystem::remove(logsDir / L"bedrocklod_crash.log", ec);
    std::filesystem::remove(logsDir / L"bedrockinjector_host.log", ec);
    std::filesystem::remove(logsDir / L"bedrocklod.log", ec);
    std::filesystem::remove(logsDir / L"vibrantpt_standalone.log", ec);
}

bool PollStartupHealth(std::wstring& outDiag) {
    // Poll unified logs\bedrockinjector.log, logs\bedrockinjector_crash.log (+ standalone fallbacks) for up to 12 seconds
    const ULONGLONG t0 = GetTickCount64();
    bool vptOk = !g_State.enableVibrantPt;
    bool lodOk = !g_State.enableBedrockLod;
    std::error_code ec;

    while ((GetTickCount64() - t0) < 12000ull) {
        if (std::filesystem::is_regular_file(g_State.logsDir / L"bedrockinjector_crash.log", ec)) {
            outDiag = L"Mod crash detected! Check logs\\bedrockinjector_crash.log.";
            return false;
        }
        if (std::filesystem::is_regular_file(g_State.logsDir / L"vibrantpt_crash.log", ec)) {
            outDiag = L"VibrantPT crash detected! Check logs\\vibrantpt_crash.log.";
            return false;
        }
        if (std::filesystem::is_regular_file(g_State.logsDir / L"bedrocklod_crash.log", ec)) {
            outDiag = L"BedrockLOD crash detected! Check logs\\bedrocklod_crash.log.";
            return false;
        }
        const std::string unified = ReadUtf8File(g_State.logsDir / L"bedrockinjector.log");
        if (!vptOk) {
            if (unified.find("[VPT]") != std::string::npos) {
                vptOk = true;
            } else {
                const std::string txt = ReadUtf8File(g_State.logsDir / L"vibrantpt_standalone.log");
                if (txt.find("StandaloneInitThread") != std::string::npos || txt.find("VibrantPT") != std::string::npos) {
                    vptOk = true;
                }
            }
        }
        if (!lodOk) {
            if (unified.find("[LOD]") != std::string::npos) {
                lodOk = true;
            } else {
                const std::string txt = ReadUtf8File(g_State.logsDir / L"bedrocklod.log");
                if (txt.find("BedrockLOD") != std::string::npos || txt.find("initialized") != std::string::npos) {
                    lodOk = true;
                }
            }
        }
        if (vptOk && lodOk) {
            outDiag = L"Launched & verified healthy mod startup!";
            return true;
        }
        Sleep(250u);
    }

    std::wstring warn = L"Injected, but health log timeout for:";
    if (!vptOk) warn += L" VibrantPT";
    if (!lodOk) warn += L" BedrockLOD";
    warn += L" (check logs\\bedrockinjector.log).";
    outDiag = warn;
    return true;
}

bool LaunchAndMonitor(bool silentMode, std::wstring& outMsg) {
    if (!g_State.enableVibrantPt && !g_State.enableBedrockLod) {
        outMsg = L"Enable at least one mod (VibrantPT or BedrockLOD) before launching.";
        return false;
    }

    PersistManifestFromUi();
    PersistBedrockLodSettings();

    const auto injPath = g_State.rootDir / L"BedrockInjector.exe";
    std::error_code ec;
    if (!std::filesystem::is_regular_file(injPath, ec)) {
        outMsg = L"Missing BedrockInjector.exe in runtime directory.";
        return false;
    }

    if (!g_State.aclOk) {
        if (silentMode || MessageBoxW(
                g_State.hwnd,
                L"AppContainer permissions (S-1-15-2-1) need to be granted on BedrockRuntime\\, logs\\, and lod_cache\\. Fix now?",
                L"BedrockLauncher", MB_YESNO | MB_ICONQUESTION) == IDYES) {
            RunFixPermissionsElevated();
            g_State.aclOk = CheckAppContainerAcl(g_State.rootDir) &&
                            CheckAppContainerAcl(g_State.logsDir) &&
                            CheckAppContainerAcl(g_State.lodCacheDir);
        }
    }

    // Truncate/rotate unified log and remove stale crash logs before launch
    ResetUnifiedLogs(g_State.logsDir);
    char launchBuf[256]{};
    std::snprintf(launchBuf, sizeof(launchBuf),
                  "Launching Minecraft Bedrock (VibrantPT=%d BedrockLOD=%d pack=%s lodPresetIdx=%d shadows=%d)",
                  g_State.enableVibrantPt ? 1 : 0, g_State.enableBedrockLod ? 1 : 0,
                  g_State.activePackId.c_str(), g_State.lodDistPresetIdx,
                  g_State.lodDistantShadows ? 1 : 0);
    AppendUnifiedLog(g_State.logsDir, "LAUNCHER", "INFO", launchBuf);

    std::wstring cmd = L"\"" + injPath.wstring() + L"\" --launch --manifest \"" + g_State.manifestPath.wstring() + L"\"";
    STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, g_State.rootDir.c_str(), &si, &pi)) {
        outMsg = L"Failed to launch BedrockInjector.exe.";
        return false;
    }
    WaitForSingleObject(pi.hProcess, 25000u);
    DWORD exitCode = 0u;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    if (exitCode != 0u && exitCode != STILL_ACTIVE) {
        outMsg = L"BedrockInjector exited with code " + std::to_wstring(exitCode) + L". Check logs\\.";
        return false;
    }
    return PollStartupHealth(outMsg);
}

void RefreshUiControls() {
    if (g_State.hwnd == nullptr) return;
    CheckDlgButton(g_State.hwnd, kIdChkVibrantPt,  g_State.enableVibrantPt  ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(g_State.hwnd, kIdChkBedrockLod, g_State.enableBedrockLod ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(g_State.hwnd, kIdChkLodShadows, g_State.lodDistantShadows ? BST_CHECKED : BST_UNCHECKED);

    SetDlgItemTextW(g_State.hwnd, kIdLblPeStatus, g_State.peStatusText.c_str());
    SetDlgItemTextW(g_State.hwnd, kIdLblAclStatus,
        g_State.aclOk ? L"Permissions: OK (AppContainer S-1-15-2-1 on root/logs/lod_cache)"
                      : L"Permissions: Needs Fix (click Fix Permissions)");

    HWND packCombo = GetDlgItem(g_State.hwnd, kIdComboPack);
    SendMessageW(packCombo, CB_RESETCONTENT, 0, 0);
    int selIdx = 0;
    for (int i = 0; i < static_cast<int>(g_State.packs.size()); ++i) {
        const std::wstring wname = Utf8ToWide(g_State.packs[static_cast<size_t>(i)].name);
        SendMessageW(packCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(wname.c_str()));
        if (g_State.packs[static_cast<size_t>(i)].id == g_State.activePackId) selIdx = i;
    }
    SendMessageW(packCombo, CB_SETCURSEL, static_cast<WPARAM>(selIdx), 0);
    if (!g_State.packs.empty()) {
        const auto& p = g_State.packs[static_cast<size_t>(selIdx)];
        const std::string line = (p.author.empty() ? "Unknown" : p.author) + " | v" +
                                 (p.version.empty() ? "1.0" : p.version) + " - " + p.description;
        SetDlgItemTextW(g_State.hwnd, kIdLblPackDesc, Utf8ToWide(line).c_str());
    }
    EnableWindow(packCombo, g_State.enableVibrantPt ? TRUE : FALSE);

    HWND lodCombo = GetDlgItem(g_State.hwnd, kIdComboLodDist);
    SendMessageW(lodCombo, CB_RESETCONTENT, 0, 0);
    for (const auto& pr : kLodDistPresets) {
        SendMessageW(lodCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(pr.label));
    }
    SendMessageW(lodCombo, CB_SETCURSEL, static_cast<WPARAM>(g_State.lodDistPresetIdx), 0);
    EnableWindow(lodCombo, g_State.enableBedrockLod ? TRUE : FALSE);
    EnableWindow(GetDlgItem(g_State.hwnd, kIdChkLodShadows), g_State.enableBedrockLod ? TRUE : FALSE);
    EnableWindow(GetDlgItem(g_State.hwnd, kIdBtnSeeder),     g_State.enableBedrockLod ? TRUE : FALSE);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        g_State.hwnd = hwnd;
        g_State.fontTitle = CreateFontW(-20, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
        g_State.fontBold  = CreateFontW(-14, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
        g_State.fontUi    = CreateFontW(-14, 0, 0, 0, FW_NORMAL,   FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");

        auto addCtrl = [&](const wchar_t* cls, const wchar_t* txt, DWORD style, int x, int y, int w, int h, int id, HFONT f) {
            HWND c = CreateWindowExW(0, cls, txt, WS_CHILD | WS_VISIBLE | style, x, y, w, h, hwnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), nullptr, nullptr);
            SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(f), TRUE);
            return c;
        };

        addCtrl(L"STATIC", L"BedrockLauncher  |  VibrantPT + BedrockLOD", 0, 18, 12, 480, 26, 0, g_State.fontTitle);
        addCtrl(L"STATIC", L"", 0, 18, 44, 480, 20, kIdLblPeStatus, g_State.fontUi);
        addCtrl(L"STATIC", L"", 0, 18, 68, 354, 20, kIdLblAclStatus, g_State.fontUi);
        addCtrl(L"BUTTON", L"Fix Permissions", BS_PUSHBUTTON, 378, 64, 120, 24, kIdBtnFixAcl, g_State.fontUi);

        // Mod toggles
        addCtrl(L"STATIC", L"Active Mods (Priority Order: VibrantPT -> BedrockLOD):", 0, 18, 100, 480, 20, 0, g_State.fontBold);
        addCtrl(L"BUTTON", L"VibrantPT (DXR 1.1 Path Tracing) [Priority 10]", BS_AUTOCHECKBOX, 24, 124, 460, 22, kIdChkVibrantPt, g_State.fontUi);
        addCtrl(L"BUTTON", L"BedrockLOD (Far-Horizon LOD + Distant Shadows) [Priority 20]", BS_AUTOCHECKBOX, 24, 148, 460, 22, kIdChkBedrockLod, g_State.fontUi);

        // VibrantPT Style Pack section
        addCtrl(L"STATIC", L"VibrantPT Style Pack:", 0, 18, 182, 140, 20, 0, g_State.fontBold);
        addCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL, 164, 178, 334, 160, kIdComboPack, g_State.fontUi);
        addCtrl(L"STATIC", L"", 0, 18, 208, 480, 32, kIdLblPackDesc, g_State.fontUi);

        // BedrockLOD Quick Controls
        addCtrl(L"STATIC", L"BedrockLOD Distance:", 0, 18, 248, 140, 20, 0, g_State.fontBold);
        addCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL, 164, 244, 334, 160, kIdComboLodDist, g_State.fontUi);
        addCtrl(L"BUTTON", L"Enable Distant Simple Shadows (Recommended)", BS_AUTOCHECKBOX, 18, 276, 330, 22, kIdChkLodShadows, g_State.fontUi);
        addCtrl(L"BUTTON", L"Run LevelDB Seeder", BS_PUSHBUTTON, 356, 274, 142, 26, kIdBtnSeeder, g_State.fontUi);

        // Launch & tools
        addCtrl(L"BUTTON", L"Launch Minecraft Bedrock", BS_DEFPUSHBUTTON, 18, 314, 480, 38, kIdBtnLaunch, g_State.fontBold);
        addCtrl(L"BUTTON", L"Open Packs", BS_PUSHBUTTON, 18,  362, 114, 28, kIdBtnPacks,  g_State.fontUi);
        addCtrl(L"BUTTON", L"Open Cache", BS_PUSHBUTTON, 140, 362, 114, 28, kIdBtnCache,  g_State.fontUi);
        addCtrl(L"BUTTON", L"Open Logs",  BS_PUSHBUTTON, 262, 362, 114, 28, kIdBtnLogs,   g_State.fontUi);
        addCtrl(L"BUTTON", L"Rescan",     BS_PUSHBUTTON, 384, 362, 114, 28, kIdBtnRescan, g_State.fontUi);

        addCtrl(L"STATIC", L"Ready.", 0, 18, 400, 480, 22, kIdLblStatus, g_State.fontUi);

        RefreshUiControls();
        return 0;
    }
    case WM_COMMAND: {
        const int id   = LOWORD(wp);
        const int code = HIWORD(wp);
        if (id == kIdChkVibrantPt) {
            g_State.enableVibrantPt = (IsDlgButtonChecked(hwnd, kIdChkVibrantPt) == BST_CHECKED);
            PersistManifestFromUi();
            RefreshUiControls();
        } else if (id == kIdChkBedrockLod) {
            g_State.enableBedrockLod = (IsDlgButtonChecked(hwnd, kIdChkBedrockLod) == BST_CHECKED);
            PersistManifestFromUi();
            RefreshUiControls();
        } else if (id == kIdChkLodShadows) {
            g_State.lodDistantShadows = (IsDlgButtonChecked(hwnd, kIdChkLodShadows) == BST_CHECKED);
            PersistBedrockLodSettings();
        } else if (id == kIdComboPack && code == CBN_SELCHANGE) {
            const int sel = static_cast<int>(SendMessageW(GetDlgItem(hwnd, kIdComboPack), CB_GETCURSEL, 0, 0));
            if (sel >= 0 && sel < static_cast<int>(g_State.packs.size())) {
                const auto& p = g_State.packs[static_cast<size_t>(sel)];
                g_State.activePackId = p.id;
                PersistActivePack(p);
                const std::string line = (p.author.empty() ? "Unknown" : p.author) + " | v" +
                                         (p.version.empty() ? "1.0" : p.version) + " - " + p.description;
                SetDlgItemTextW(hwnd, kIdLblPackDesc, Utf8ToWide(line).c_str());
            }
        } else if (id == kIdComboLodDist && code == CBN_SELCHANGE) {
            const int sel = static_cast<int>(SendMessageW(GetDlgItem(hwnd, kIdComboLodDist), CB_GETCURSEL, 0, 0));
            if (sel >= 0 && sel < static_cast<int>(std::size(kLodDistPresets))) {
                g_State.lodDistPresetIdx = sel;
                PersistBedrockLodSettings();
            }
        } else if (id == kIdBtnFixAcl) {
            RunFixPermissionsElevated();
            ScanState();
            RefreshUiControls();
        } else if (id == kIdBtnRescan) {
            ScanState();
            RefreshUiControls();
            SetDlgItemTextW(hwnd, kIdLblStatus, L"Rescanned manifest, packs, PE offsets, and AppContainer ACLs.");
        } else if (id == kIdBtnPacks) {
            ShellExecuteW(hwnd, L"open", g_State.vptPacksDir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        } else if (id == kIdBtnCache) {
            ShellExecuteW(hwnd, L"open", g_State.lodCacheDir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        } else if (id == kIdBtnLogs) {
            ShellExecuteW(hwnd, L"open", g_State.logsDir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        } else if (id == kIdBtnSeeder) {
            const auto seederExe = g_State.lodDir / L"BedrockLOD-Seeder.exe";
            std::error_code ec;
            if (!std::filesystem::is_regular_file(seederExe, ec)) {
                MessageBoxW(hwnd, L"BedrockLOD\\BedrockLOD-Seeder.exe not found.", L"BedrockLOD Seeder", MB_OK | MB_ICONWARNING);
            } else {
                const std::wstring params = L"/K \"\"" + seederExe.wstring() + L"\" --list --out \"" + g_State.lodCacheDir.wstring() + L"\"\"";
                ShellExecuteW(hwnd, L"open", L"cmd.exe", params.c_str(), g_State.lodDir.c_str(), SW_SHOWNORMAL);
            }
        } else if (id == kIdBtnLaunch) {
            SetDlgItemTextW(hwnd, kIdLblStatus, L"Launching Minecraft Bedrock & verifying mod startup...");
            UpdateWindow(hwnd);
            std::wstring status;
            if (LaunchAndMonitor(false, status)) {
                SetDlgItemTextW(hwnd, kIdLblStatus, status.c_str());
                PostQuitMessage(0);
            } else {
                SetDlgItemTextW(hwnd, kIdLblStatus, status.c_str());
                MessageBoxW(hwnd, status.c_str(), L"BedrockLauncher", MB_OK | MB_ICONERROR);
            }
        }
        return 0;
    }
    case WM_DESTROY:
        if (g_State.fontTitle) DeleteObject(g_State.fontTitle);
        if (g_State.fontBold)  DeleteObject(g_State.fontBold);
        if (g_State.fontUi)    DeleteObject(g_State.fontUi);
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

} // namespace
} // namespace bedrockinjector

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR cmdLine, int nCmdShow) {
    using namespace bedrockinjector;
    SetProcessDPIAware();

    wchar_t exePath[MAX_PATH]{};
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    g_State.rootDir         = std::filesystem::path(exePath).parent_path();
    g_State.logsDir         = g_State.rootDir / L"logs";
    g_State.lodCacheDir     = g_State.rootDir / L"lod_cache";
    g_State.manifestPath    = g_State.rootDir / L"bedrock_mods.json";
    g_State.vptDir          = g_State.rootDir / L"VibrantPT";
    g_State.vptPacksDir     = g_State.vptDir  / L"packs";
    g_State.vptSettingsPath = g_State.logsDir / L"vibrantpt_settings.json";
    g_State.lodDir          = g_State.rootDir / L"BedrockLOD";
    g_State.lodSettingsPath = g_State.logsDir / L"bedrocklod_settings.json";

    std::error_code ec;
    std::filesystem::create_directories(g_State.logsDir, ec);
    std::filesystem::create_directories(g_State.lodCacheDir, ec);

    if (cmdLine != nullptr && std::wcsstr(cmdLine, L"--fix-acls") != nullptr) {
        const bool ok1 = RunIcaclsDirect(g_State.rootDir,     L"*S-1-15-2-1:(OI)(CI)(RX)");
        const bool ok2 = RunIcaclsDirect(g_State.logsDir,     L"*S-1-15-2-1:(OI)(CI)(M)");
        const bool ok3 = RunIcaclsDirect(g_State.lodCacheDir, L"*S-1-15-2-1:(OI)(CI)(M)");
        return (ok1 && ok2 && ok3) ? 0 : 1;
    }

    ScanState();

    const bool silent = (cmdLine != nullptr && std::wcsstr(cmdLine, L"--silent") != nullptr);
    if (silent) {
        std::wstring status;
        if (!LaunchAndMonitor(true, status)) {
            MessageBoxW(nullptr, status.c_str(), L"BedrockLauncher", MB_OK | MB_ICONERROR);
            return 1;
        }
        return 0;
    }

    WNDCLASSW wc{};
    wc.lpfnWndProc   = WndProc;
    wc.hInstance     = hInst;
    wc.lpszClassName = L"BedrockLauncherWnd";
    wc.hCursor       = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(
        0, wc.lpszClassName, L"BedrockLauncher — VibrantPT & BedrockLOD",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 532, 468,
        nullptr, nullptr, hInst, nullptr
    );
    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
