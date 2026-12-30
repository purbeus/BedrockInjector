// BedrockLauncher - Shared Native Win32 Multi-Mod Launcher for VibrantPT & BedrockLOD
// Zero external runtime dependencies: standard Windows system DLLs only.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>
#include <AclAPI.h>
#include <bcrypt.h>
#include <CommCtrl.h>
#include <dxgi1_4.h>
#include <sddl.h>
#include <shellapi.h>
#include <TlHelp32.h>
#include <winhttp.h>

#include "Manifest.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace bedrockinjector {
namespace {

constexpr const char* kDefaultAppVersion = "2.0.0-dev";
constexpr const char* kDefaultUpdateRepo = "purbeus/BedrockInjector";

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
constexpr int kIdBtnUpdate      = 118;
constexpr int kIdBtnSubmitLogs  = 119;

constexpr int kIdLblTitle       = 200;
constexpr int kIdLblPeStatus    = 201;
constexpr int kIdLblAclStatus   = 202;
constexpr int kIdLblPackDesc    = 203;
constexpr int kIdLblStatus      = 204;

struct GithubReleaseInfo {
    bool        valid       = false;
    bool        hasUpdate   = false;
    std::string tagName;
    std::string cleanVer;
    std::string htmlUrl;
    std::string zipName;
    std::string zipUrl;
    uint64_t    zipSize     = 0ull;
    std::string sumsUrl;
};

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

    std::string            installedVersion = kDefaultAppVersion;
    std::string            updateRepo       = kDefaultUpdateRepo;
    GithubReleaseInfo      latestRelease;
    bool                   updateBusy       = false;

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

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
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
    auto compareVersionDesc = [](const std::string& a, const std::string& b) -> bool {
        size_t ia = 0u, ib = 0u;
        while (ia < a.size() || ib < b.size()) {
            uint64_t va = 0ull, vb = 0ull;
            while (ia < a.size() && a[ia] >= '0' && a[ia] <= '9') { va = va * 10ull + static_cast<uint64_t>(a[ia++] - '0'); }
            while (ib < b.size() && b[ib] >= '0' && b[ib] <= '9') { vb = vb * 10ull + static_cast<uint64_t>(b[ib++] - '0'); }
            if (va != vb) return va > vb;
            while (ia < a.size() && (a[ia] < '0' || a[ia] > '9')) ++ia;
            while (ib < b.size() && (b[ib] < '0' || b[ib] > '9')) ++ib;
        }
        return a > b;
    };
    std::sort(cands.begin(), cands.end(), [&](const auto& a, const auto& b) { return compareVersionDesc(a.first, b.first); });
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
    // S-04: /L acts on symbolic links themselves rather than traversing out-of-tree targets
    std::wstring cmd = L"\"" + icaclsExe + L"\" \"" + dir.wstring() + L"\" /grant \"" + grantArg + L"\" /T /L /Q";
    STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
    if (!CreateProcessW(icaclsExe.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return false;
    const DWORD wr = WaitForSingleObject(pi.hProcess, 15000u);
    DWORD ec = 1u;
    if (wr == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return (wr == WAIT_OBJECT_0) && (ec == 0u);
}

bool RunFixPermissionsElevated(std::wstring* outErr = nullptr) {
    wchar_t selfExe[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(nullptr, selfExe, MAX_PATH);
    if (len == 0u || len >= MAX_PATH) {
        if (outErr) *outErr = L"Failed to resolve BedrockLauncher.exe path.";
        return false;
    }
    SHELLEXECUTEINFOW sei{};
    sei.cbSize       = sizeof(sei);
    sei.fMask        = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb       = L"runas";
    sei.lpFile       = selfExe;
    sei.lpParameters = L"--fix-acls";
    sei.nShow        = SW_HIDE;
    if (!ShellExecuteExW(&sei) || sei.hProcess == nullptr) {
        const DWORD err = GetLastError();
        if (outErr) {
            *outErr = (err == ERROR_CANCELLED)
                ? L"Administrator elevation was canceled by user."
                : (L"Failed to start elevated ACL fix (Win32 err=" + std::to_wstring(err) + L").");
        }
        return false;
    }
    const DWORD wr = WaitForSingleObject(sei.hProcess, 20000u);
    DWORD exitCode = 1u;
    if (wr == WAIT_OBJECT_0) {
        GetExitCodeProcess(sei.hProcess, &exitCode);
    }
    CloseHandle(sei.hProcess);
    if (wr != WAIT_OBJECT_0) {
        if (outErr) *outErr = L"Elevated icacls permission update timed out.";
        return false;
    }
    if (exitCode != 0u) {
        if (outErr) *outErr = L"Elevated icacls failed (exit code " + std::to_wstring(exitCode) + L"). Check folder ownership/ACLs.";
        return false;
    }
    return true;
}

void UpsertJsonKey(std::string& txt, const std::string& key, const std::string& rawVal) {
    if (txt.empty()) {
        txt = "{\n  \"" + EscapeJsonString(key) + "\": " + rawVal + "\n}\n";
        return;
    }
    const std::string needle = "\"" + EscapeJsonString(key) + "\"";
    // String-aware top-level key scan so values containing the key name or commas/braces are never corrupted
    size_t pos = std::string::npos;
    int depth = 0;
    for (size_t i = 0u; i < txt.size(); ++i) {
        const char c = txt[i];
        if (c == '"') {
            const size_t strStart = i;
            ++i;
            while (i < txt.size() && txt[i] != '"') {
                if (txt[i] == '\\' && i + 1u < txt.size()) ++i;
                ++i;
            }
            if (depth == 1 && i < txt.size()) {
                const size_t strLen = i - strStart + 1u;
                if (strLen == needle.size() && txt.compare(strStart, strLen, needle) == 0) {
                    size_t look = i + 1u;
                    while (look < txt.size() && (txt[look] == ' ' || txt[look] == '\t' || txt[look] == '\r' || txt[look] == '\n')) ++look;
                    if (look < txt.size() && txt[look] == ':') {
                        pos = look;
                        break;
                    }
                }
            }
            continue;
        }
        if (c == '{') ++depth;
        else if (c == '}') --depth;
    }
    if (pos != std::string::npos) {
        size_t valStart = pos + 1u;
        while (valStart < txt.size() && (txt[valStart] == ' ' || txt[valStart] == '\t')) ++valStart;
        size_t end = valStart;
        if (valStart < txt.size() && txt[valStart] == '"') {
            ++end;
            while (end < txt.size() && txt[end] != '"') {
                if (txt[end] == '\\' && end + 1u < txt.size()) ++end;
                ++end;
            }
            if (end < txt.size()) ++end;
        } else {
            end = txt.find_first_of(",\r\n}", valStart);
            if (end == std::string::npos) end = txt.size();
        }
        txt.replace(pos + 1u, end - (pos + 1u), " " + rawVal);
        return;
    }
    size_t closeBrace = txt.rfind('}');
    if (closeBrace != std::string::npos) {
        size_t prevNonWs = closeBrace;
        while (prevNonWs > 0u && (txt[prevNonWs - 1u] == ' ' || txt[prevNonWs - 1u] == '\t' ||
                                  txt[prevNonWs - 1u] == '\r' || txt[prevNonWs - 1u] == '\n')) {
            --prevNonWs;
        }
        const bool needComma = (prevNonWs > 0u && txt[prevNonWs - 1u] != '{' && txt[prevNonWs - 1u] != ',');
        const std::string insertion = (needComma ? ",\n" : "\n") + std::string("  \"") + EscapeJsonString(key) + "\": " + rawVal + "\n";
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

    // Installed version (version.txt override if present, else compiled kDefaultAppVersion)
    g_State.installedVersion = kDefaultAppVersion;
    const std::string verTxt = ReadUtf8File(g_State.rootDir / L"version.txt");
    if (!verTxt.empty()) {
        std::string trimmed;
        for (char c : verTxt) {
            if (c != '\r' && c != '\n' && c != ' ' && c != '\t') trimmed.push_back(c);
        }
        if (!trimmed.empty() && trimmed.size() <= 32u) {
            if (trimmed[0] == 'v' || trimmed[0] == 'V') trimmed.erase(0u, 1u);
            if (!trimmed.empty()) g_State.installedVersion = trimmed;
        }
    }
    g_State.updateRepo = kDefaultUpdateRepo;
    const std::string manTxt = ReadUtf8File(g_State.manifestPath);
    std::string customRepo;
    if (ExtractJsonStringField(manTxt, "updaterRepo", customRepo) &&
        customRepo.find('/') != std::string::npos && customRepo.size() <= 96u) {
        g_State.updateRepo = customRepo;
    }
}

std::string StripLeadingV(const std::string& v) {
    if (!v.empty() && (v[0] == 'v' || v[0] == 'V')) return v.substr(1u);
    return v;
}

int CompareSemVer(const std::string& aRaw, const std::string& bRaw) {
    const std::string a = StripLeadingV(aRaw);
    const std::string b = StripLeadingV(bRaw);
    size_t ia = 0u, ib = 0u;
    for (int part = 0; part < 4; ++part) {
        uint64_t va = 0ull, vb = 0ull;
        bool hasA = false, hasB = false;
        while (ia < a.size() && a[ia] >= '0' && a[ia] <= '9') {
            va = va * 10ull + static_cast<uint64_t>(a[ia++] - '0');
            hasA = true;
        }
        while (ib < b.size() && b[ib] >= '0' && b[ib] <= '9') {
            vb = vb * 10ull + static_cast<uint64_t>(b[ib++] - '0');
            hasB = true;
        }
        if (!hasA && !hasB) break;
        if (va != vb) return (va > vb) ? 1 : -1;
        if (ia < a.size() && a[ia] == '.') ++ia;
        if (ib < b.size() && b[ib] == '.') ++ib;
    }
    return 0;
}

bool IsProcessRunningByName(const wchar_t* exeName) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0u);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    bool found = false;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exeName) == 0) {
                found = true;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

bool IsAllowedGithubHost(const std::wstring& host) {
    static constexpr const wchar_t* kAllowed[] = {
        L"api.github.com",
        L"github.com",
        L"objects.githubusercontent.com",
        L"release-assets.githubusercontent.com",
        L"codeload.github.com",
        L"uploads.github.com",
    };
    for (const wchar_t* h : kAllowed) {
        if (_wcsicmp(host.c_str(), h) == 0) return true;
    }
    return false;
}

struct ParsedHttpsUrl {
    std::wstring host;
    std::wstring pathAndQuery;
    INTERNET_PORT port = INTERNET_DEFAULT_HTTPS_PORT;
    bool ok = false;
};

ParsedHttpsUrl ParseStrictGithubHttpsUrl(const std::string& urlUtf8) {
    ParsedHttpsUrl out{};
    const std::wstring wurl = Utf8ToWide(urlUtf8);
    if (wurl.empty()) return out;
    URL_COMPONENTSW uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t hostBuf[256]{};
    wchar_t pathBuf[2048]{};
    wchar_t extraBuf[1024]{};
    uc.lpszHostName      = hostBuf;
    uc.dwHostNameLength  = static_cast<DWORD>(std::size(hostBuf));
    uc.lpszUrlPath       = pathBuf;
    uc.dwUrlPathLength   = static_cast<DWORD>(std::size(pathBuf));
    uc.lpszExtraInfo     = extraBuf;
    uc.dwExtraInfoLength = static_cast<DWORD>(std::size(extraBuf));
    if (!WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0u, &uc)) return out;
    if (uc.nScheme != INTERNET_SCHEME_HTTPS) return out;
    out.host = std::wstring(uc.lpszHostName, uc.dwHostNameLength);
    if (!IsAllowedGithubHost(out.host)) return out;
    out.pathAndQuery = std::wstring(uc.lpszUrlPath, uc.dwUrlPathLength) +
                       std::wstring(uc.lpszExtraInfo, uc.dwExtraInfoLength);
    if (out.pathAndQuery.empty()) out.pathAndQuery = L"/";
    out.port = uc.nPort ? uc.nPort : INTERNET_DEFAULT_HTTPS_PORT;
    out.ok   = true;
    return out;
}

bool WinHttpFetchGithub(
    const std::string&           startUrl,
    const wchar_t*               acceptHdr,
    DWORD                        timeoutMs,
    std::string*                 outMemory,
    const std::filesystem::path* outFilePath,
    size_t                       maxBytes,
    HWND                         progressHwnd,
    UINT                         progressMsg,
    std::wstring&                outErr
) {
    std::string curUrl = startUrl;
    const std::wstring ua = L"BedrockLauncher/" + Utf8ToWide(g_State.installedVersion);

    HINTERNET hSession = WinHttpOpen(ua.c_str(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0u);
    if (hSession == nullptr) {
        outErr = L"WinHTTP initialization failed.";
        return false;
    }
    WinHttpSetTimeouts(hSession, static_cast<int>(timeoutMs), static_cast<int>(timeoutMs),
                       static_cast<int>(timeoutMs), static_cast<int>(std::max<DWORD>(timeoutMs, 30000u)));
    DWORD secProto = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &secProto, sizeof(secProto));

    bool ok = false;
    for (int hop = 0; hop < 6; ++hop) {
        const ParsedHttpsUrl u = ParseStrictGithubHttpsUrl(curUrl);
        if (!u.ok) {
            outErr = L"Blocked non-GitHub or non-HTTPS URL during update.";
            break;
        }
        HINTERNET hConn = WinHttpConnect(hSession, u.host.c_str(), u.port, 0u);
        if (hConn == nullptr) {
            outErr = L"Failed to connect to GitHub (" + u.host + L").";
            break;
        }
        HINTERNET hReq = WinHttpOpenRequest(hConn, L"GET", u.pathAndQuery.c_str(), nullptr,
                                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
        if (hReq == nullptr) {
            WinHttpCloseHandle(hConn);
            outErr = L"Failed to create HTTPS request.";
            break;
        }
        // Disable auto-redirect so every redirect hop is explicitly validated against IsAllowedGithubHost!
        DWORD redirPol = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(hReq, WINHTTP_OPTION_REDIRECT_POLICY, &redirPol, sizeof(redirPol));
        if (acceptHdr != nullptr && acceptHdr[0] != L'\0') {
            std::wstring hdr = std::wstring(L"Accept: ") + acceptHdr + L"\r\n";
            WinHttpAddRequestHeaders(hReq, hdr.c_str(), static_cast<DWORD>(hdr.size()), WINHTTP_ADDREQ_FLAG_ADD);
        }

        if (!WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0u, WINHTTP_NO_REQUEST_DATA, 0u, 0u, 0u) ||
            !WinHttpReceiveResponse(hReq, nullptr)) {
            const DWORD err = GetLastError();
            WinHttpCloseHandle(hReq);
            WinHttpCloseHandle(hConn);
            outErr = L"GitHub request failed (WinHTTP err=" + std::to_wstring(err) + L").";
            break;
        }

        DWORD statusCode = 0u;
        DWORD scSize     = sizeof(statusCode);
        WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &scSize, WINHTTP_NO_HEADER_INDEX);

        if (statusCode == 301u || statusCode == 302u || statusCode == 303u || statusCode == 307u || statusCode == 308u) {
            wchar_t locBuf[2048]{};
            DWORD locBytes = sizeof(locBuf) - sizeof(wchar_t);
            if (!WinHttpQueryHeaders(hReq, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX,
                                     locBuf, &locBytes, WINHTTP_NO_HEADER_INDEX)) {
                WinHttpCloseHandle(hReq);
                WinHttpCloseHandle(hConn);
                outErr = L"Redirect response missing Location header.";
                break;
            }
            const int utf8Len = WideCharToMultiByte(CP_UTF8, 0, locBuf, -1, nullptr, 0, nullptr, nullptr);
            std::string nextUrl;
            if (utf8Len > 1) {
                nextUrl.resize(static_cast<size_t>(utf8Len - 1));
                WideCharToMultiByte(CP_UTF8, 0, locBuf, -1, nextUrl.data(), utf8Len - 1, nullptr, nullptr);
            }
            WinHttpCloseHandle(hReq);
            WinHttpCloseHandle(hConn);
            curUrl = std::move(nextUrl);
            continue;
        }

        if (statusCode == 404u) {
            WinHttpCloseHandle(hReq);
            WinHttpCloseHandle(hConn);
            outErr = L"No published GitHub release found yet.";
            break;
        }
        if (statusCode != 200u) {
            WinHttpCloseHandle(hReq);
            WinHttpCloseHandle(hConn);
            outErr = L"GitHub returned HTTP " + std::to_wstring(statusCode) + L".";
            break;
        }

        uint64_t totalLen = 0ull;
        wchar_t clBuf[64]{};
        DWORD clBytes = sizeof(clBuf) - sizeof(wchar_t);
        if (WinHttpQueryHeaders(hReq, WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_HEADER_NAME_BY_INDEX,
                                clBuf, &clBytes, WINHTTP_NO_HEADER_INDEX)) {
            totalLen = std::wcstoull(clBuf, nullptr, 10);
        }

        std::ofstream ofs;
        if (outFilePath != nullptr) {
            std::error_code ec;
            if (outFilePath->has_parent_path()) std::filesystem::create_directories(outFilePath->parent_path(), ec);
            ofs.open(*outFilePath, std::ios::binary | std::ios::trunc);
            if (!ofs.is_open()) {
                WinHttpCloseHandle(hReq);
                WinHttpCloseHandle(hConn);
                outErr = L"Failed to open download destination file.";
                break;
            }
        }
        if (outMemory != nullptr) outMemory->clear();

        std::vector<char> buf(65536u);
        uint64_t received = 0ull;
        ULONGLONG lastUiMs = 0ull;
        bool readOk = true;
        for (;;) {
            DWORD avail = 0u;
            if (!WinHttpQueryDataAvailable(hReq, &avail)) { readOk = false; break; }
            if (avail == 0u) break;
            while (avail > 0u) {
                const DWORD toRead = std::min<DWORD>(avail, static_cast<DWORD>(buf.size()));
                DWORD got = 0u;
                if (!WinHttpReadData(hReq, buf.data(), toRead, &got)) { readOk = false; break; }
                if (got == 0u) break;
                received += got;
                if (received > maxBytes) {
                    readOk = false;
                    outErr = L"Download exceeded safety size limit.";
                    break;
                }
                if (outMemory != nullptr) outMemory->append(buf.data(), got);
                if (outFilePath != nullptr) {
                    ofs.write(buf.data(), static_cast<std::streamsize>(got));
                    if (!ofs.good()) { readOk = false; outErr = L"Disk write failed during download."; break; }
                }
                avail -= got;
                if (progressHwnd != nullptr && progressMsg != 0u) {
                    const ULONGLONG now = GetTickCount64();
                    if (now - lastUiMs >= 150ull) {
                        lastUiMs = now;
                        const uint32_t mbDone = static_cast<uint32_t>(received / (1024ull * 1024ull));
                        const uint32_t mbTot  = static_cast<uint32_t>(totalLen / (1024ull * 1024ull));
                        PostMessageW(progressHwnd, progressMsg, static_cast<WPARAM>(mbDone), static_cast<LPARAM>(mbTot));
                    }
                }
            }
            if (!readOk) break;
        }
        if (outFilePath != nullptr) {
            ofs.flush();
            ofs.close();
        }
        WinHttpCloseHandle(hReq);
        WinHttpCloseHandle(hConn);
        if (!readOk && outErr.empty()) outErr = L"Network error while reading response from GitHub.";
        ok = readOk;
        break;
    }

    WinHttpCloseHandle(hSession);
    return ok;
}

bool ComputeFileSha256Hex(const std::filesystem::path& filePath, std::string& outHex) {
    outHex.clear();
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0u) != 0) return false;

    DWORD objLen = 0u, hashLen = 0u, cbData = 0u;
    if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cbData, 0u) != 0 ||
        BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLen), sizeof(hashLen), &cbData, 0u) != 0 ||
        hashLen != 32u) {
        BCryptCloseAlgorithmProvider(hAlg, 0u);
        return false;
    }

    std::vector<UCHAR> hashObj(objLen);
    if (BCryptCreateHash(hAlg, &hHash, hashObj.data(), objLen, nullptr, 0u, 0u) != 0) {
        BCryptCloseAlgorithmProvider(hAlg, 0u);
        return false;
    }

    std::ifstream ifs(filePath, std::ios::binary);
    bool ok = ifs.is_open();
    std::vector<char> chunk(65536u);
    while (ok && ifs) {
        ifs.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        const std::streamsize n = ifs.gcount();
        if (n > 0) {
            if (BCryptHashData(hHash, reinterpret_cast<PUCHAR>(chunk.data()), static_cast<ULONG>(n), 0u) != 0) {
                ok = false;
            }
        }
    }

    UCHAR digest[32]{};
    if (ok && BCryptFinishHash(hHash, digest, 32u, 0u) == 0) {
        static constexpr char kHex[] = "0123456789ABCDEF";
        outHex.reserve(64u);
        for (int i = 0; i < 32; ++i) {
            outHex.push_back(kHex[(digest[i] >> 4u) & 0xFu]);
            outHex.push_back(kHex[ digest[i]        & 0xFu]);
        }
    } else {
        ok = false;
    }

    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0u);
    return ok;
}

bool ParseGithubReleaseJson(const std::string& json, GithubReleaseInfo& out) {
    out = {};
    if (!ExtractJsonStringField(json, "tag_name", out.tagName) || out.tagName.empty()) return false;
    out.cleanVer = StripLeadingV(out.tagName);
    ExtractJsonStringField(json, "html_url", out.htmlUrl);

    // Scan "assets": [ { ... }, { ... } ] objects with string-aware brace matching
    const size_t assetsKey = json.find("\"assets\"");
    if (assetsKey != std::string::npos) {
        const size_t arrBeg = json.find('[', assetsKey);
        if (arrBeg != std::string::npos) {
            int arrDepth = 0;
            int objDepth = 0;
            size_t objStart = std::string::npos;
            bool inStr = false;
            for (size_t i = arrBeg; i < json.size(); ++i) {
                const char c = json[i];
                if (inStr) {
                    if (c == '\\' && i + 1u < json.size()) { ++i; continue; }
                    if (c == '"') inStr = false;
                    continue;
                }
                if (c == '"') { inStr = true; continue; }
                if (c == '[') { ++arrDepth; continue; }
                if (c == ']') {
                    --arrDepth;
                    if (arrDepth <= 0) break;
                    continue;
                }
                if (arrDepth == 1 && c == '{') {
                    if (objDepth == 0) objStart = i;
                    ++objDepth;
                } else if (arrDepth == 1 && c == '}') {
                    --objDepth;
                    if (objDepth == 0 && objStart != std::string::npos) {
                        const std::string obj = json.substr(objStart, i - objStart + 1u);
                        std::string aName, aUrl;
                        if (ExtractJsonStringField(obj, "name", aName) &&
                            ExtractJsonStringField(obj, "browser_download_url", aUrl)) {
                            std::string loName = aName;
                            for (char& ch : loName) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                            if (loName == "sha256sums.txt") {
                                out.sumsUrl = aUrl;
                            } else if (loName.size() > 4u && loName.substr(loName.size() - 4u) == ".zip") {
                                const bool prefer = (loName.find("bedrockinjector-suite") != std::string::npos);
                                if (out.zipUrl.empty() || prefer) {
                                    out.zipName = aName;
                                    out.zipUrl  = aUrl;
                                    int sz = 0;
                                    if (ExtractJsonIntField(obj, "size", sz) && sz > 0) {
                                        out.zipSize = static_cast<uint64_t>(sz);
                                    }
                                }
                            }
                        }
                        objStart = std::string::npos;
                    }
                }
            }
        }
    }

    out.valid     = !out.tagName.empty();
    out.hasUpdate = out.valid && (CompareSemVer(out.cleanVer, g_State.installedVersion) > 0);
    return out.valid;
}

bool ExtractExpectedSha256(const std::string& sumsTxt, const std::string& fileName, std::string& outHash) {
    outHash.clear();
    std::istringstream iss(sumsTxt);
    std::string line;
    while (std::getline(iss, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' ')) line.pop_back();
        if (line.size() < 66u || line[0] == '#') continue;
        const std::string h = line.substr(0u, 64u);
        bool hexOk = true;
        for (char c : h) {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) { hexOk = false; break; }
        }
        if (!hexOk) continue;
        size_t p = 64u;
        while (p < line.size() && (line[p] == ' ' || line[p] == '\t' || line[p] == '*')) ++p;
        const std::string fn = line.substr(p);
        if (_stricmp(fn.c_str(), fileName.c_str()) == 0) {
            outHash = h;
            for (char& c : outHash) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            return true;
        }
    }
    return false;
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
            std::wstring aclErr;
            if (!RunFixPermissionsElevated(&aclErr)) {
                outMsg = aclErr.empty() ? L"Failed to apply AppContainer ACL permissions." : aclErr;
                return false;
            }
            g_State.aclOk = CheckAppContainerAcl(g_State.rootDir) &&
                            CheckAppContainerAcl(g_State.logsDir) &&
                            CheckAppContainerAcl(g_State.lodCacheDir);
            if (!g_State.aclOk) {
                outMsg = L"AppContainer ACL verification still failed after elevation. Check folder security.";
                return false;
            }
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
    const DWORD waitRes = WaitForSingleObject(pi.hProcess, 25000u);
    DWORD exitCode = 0u;
    if (waitRes == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &exitCode);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    if (waitRes != WAIT_OBJECT_0) {
        outMsg = L"BedrockInjector.exe timed out waiting for Minecraft Bedrock.";
        return false;
    }
    if (exitCode != 0u && exitCode != STILL_ACTIVE) {
        outMsg = L"BedrockInjector exited with code " + std::to_wstring(exitCode) + L". Check logs\\.";
        return false;
    }
    return PollStartupHealth(outMsg);
}

constexpr UINT kMsgLaunchDone       = WM_APP + 1u;
constexpr UINT kMsgUpdateCheckDone  = WM_APP + 2u;
constexpr UINT kMsgUpdateProgress   = WM_APP + 3u;
constexpr UINT kMsgUpdateApplyDone  = WM_APP + 4u;
constexpr UINT kMsgUpdateStage      = WM_APP + 5u;

std::filesystem::path GetSelfExePath() {
    std::wstring buf(1024u, L'\0');
    for (;;) {
        const DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0u) return {};
        if (len < buf.size() - 1u) {
            buf.resize(len);
            return std::filesystem::path(buf);
        }
        if (buf.size() >= 32768u) return {};
        buf.resize(buf.size() * 2u);
    }
}

std::wstring QuoteWindowsArg(const std::wstring& arg) {
    std::wstring out;
    out.reserve(arg.size() + 4u);
    out.push_back(L'"');
    size_t backslashes = 0u;
    for (wchar_t c : arg) {
        if (c == L'\\') {
            ++backslashes;
        } else if (c == L'"') {
            out.append(backslashes * 2u + 1u, L'\\');
            out.push_back(L'"');
            backslashes = 0u;
        } else {
            if (backslashes > 0u) {
                out.append(backslashes, L'\\');
                backslashes = 0u;
            }
            out.push_back(c);
        }
    }
    if (backslashes > 0u) out.append(backslashes * 2u, L'\\');
    out.push_back(L'"');
    return out;
}

std::wstring ResolvePowerShellExe() {
    wchar_t sysDir[MAX_PATH]{};
    const UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (n > 0u && n < MAX_PATH - 48u) {
        const std::filesystem::path p = std::filesystem::path(std::wstring(sysDir, n)) /
                                        L"WindowsPowerShell" / L"v1.0" / L"powershell.exe";
        std::error_code ec;
        if (std::filesystem::is_regular_file(p, ec)) return p.wstring();
    }
    return L"powershell.exe";
}

bool RunPowerShellHidden(
    const std::wstring&          psExe,
    const std::wstring&          psCommand,
    const std::filesystem::path& workDir,
    DWORD                        timeoutMs,
    DWORD*                       outExitCode = nullptr
) {
    std::wstring cmd = QuoteWindowsArg(psExe) + L" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command " +
                       QuoteWindowsArg(psCommand);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    const wchar_t* appName = (psExe != L"powershell.exe") ? psExe.c_str() : nullptr;
    if (!CreateProcessW(appName, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, workDir.c_str(), &si, &pi)) {
        return false;
    }
    const DWORD wr = WaitForSingleObject(pi.hProcess, timeoutMs);
    DWORD exitCode = 1u;
    if (wr == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &exitCode);
    } else {
        TerminateProcess(pi.hProcess, 1u);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (outExitCode) *outExitCode = exitCode;
    return (wr == WAIT_OBJECT_0 && exitCode == 0u);
}

void ClearZoneIdentifier(const std::filesystem::path& filePath) {
    const std::wstring ads = filePath.wstring() + L":Zone.Identifier";
    DeleteFileW(ads.c_str());
}

bool CopyFileWithRetryAndRenameAside(
    const std::filesystem::path& src,
    const std::filesystem::path& dst,
    DWORD&                       outErr
) {
    outErr = ERROR_SUCCESS;
    std::error_code ec;
    if (dst.has_parent_path()) {
        std::filesystem::create_directories(dst.parent_path(), ec);
    }

    const DWORD dstAttr = GetFileAttributesW(dst.c_str());
    if (dstAttr != INVALID_FILE_ATTRIBUTES && (dstAttr & FILE_ATTRIBUTE_READONLY) != 0u) {
        SetFileAttributesW(dst.c_str(), dstAttr & ~FILE_ATTRIBUTE_READONLY);
    }

    DWORD lastErr = ERROR_SUCCESS;
    for (int attempt = 0; attempt < 30; ++attempt) {
        if (CopyFileW(src.c_str(), dst.c_str(), FALSE)) {
            ClearZoneIdentifier(dst);
            return true;
        }
        lastErr = GetLastError();
        if (lastErr == ERROR_SHARING_VIOLATION || lastErr == ERROR_ACCESS_DENIED || lastErr == ERROR_USER_MAPPED_FILE) {
            // Windows permits renaming an active/mapped EXE or DLL aside so the replacement can be copied into place
            std::filesystem::path oldPath = dst.wstring() + L".old";
            if (!MoveFileExW(dst.c_str(), oldPath.c_str(), MOVEFILE_REPLACE_EXISTING)) {
                oldPath = dst.wstring() + L".old." + std::to_wstring(GetCurrentProcessId());
                MoveFileExW(dst.c_str(), oldPath.c_str(), MOVEFILE_REPLACE_EXISTING);
            }
            if (CopyFileW(src.c_str(), dst.c_str(), FALSE)) {
                ClearZoneIdentifier(dst);
                return true;
            }
            lastErr = GetLastError();
        }
        Sleep(250u);
    }
    outErr = lastErr;
    return false;
}

int RunApplyUpdateMode(
    DWORD                        parentPid,
    const std::filesystem::path& srcRoot,
    const std::filesystem::path& dstRoot,
    const std::filesystem::path& stagingDir,
    bool                         noRelaunch
) {
    std::error_code ec;
    if (srcRoot.empty() || dstRoot.empty() ||
        !std::filesystem::is_directory(srcRoot, ec) ||
        !std::filesystem::is_directory(dstRoot, ec) ||
        !std::filesystem::is_regular_file(srcRoot / L"BedrockLauncher.exe", ec) ||
        !std::filesystem::is_regular_file(srcRoot / L"BedrockInjector.exe", ec)) {
        if (!noRelaunch) {
            MessageBoxW(nullptr, L"Staged update directory is missing required binaries.", L"BedrockLauncher — Update", MB_OK | MB_ICONERROR);
        }
        return 2;
    }

    const auto logsDir = dstRoot / L"logs";
    std::filesystem::create_directories(logsDir, ec);

    if (parentPid != 0u) {
        if (HANDLE hParent = OpenProcess(SYNCHRONIZE, FALSE, parentPid)) {
            WaitForSingleObject(hParent, 30000u);
            CloseHandle(hParent);
        }
        Sleep(200u);
    }

    AppendUnifiedLog(logsDir, "UPDATER", "INFO",
                     "Applying staged update into " + WideToUtf8(dstRoot.wstring()));

    size_t copiedCount = 0u;
    std::filesystem::path failedRel;
    DWORD failedErr = ERROR_SUCCESS;

    for (std::filesystem::recursive_directory_iterator it(srcRoot, ec), end; !ec && it != end; it.increment(ec)) {
        const auto rel = it->path().lexically_relative(srcRoot);
        if (rel.empty()) continue;

        const std::wstring top = rel.begin()->wstring();
        if (_wcsicmp(top.c_str(), L"logs") == 0 ||
            _wcsicmp(top.c_str(), L"lod_cache") == 0 ||
            _wcsicmp(top.c_str(), L"_update_staging") == 0) {
            if (it->is_directory(ec)) it.disable_recursion_pending();
            continue;
        }

        const auto dstPath = dstRoot / rel;
        if (it->is_directory(ec)) {
            std::filesystem::create_directories(dstPath, ec);
            continue;
        }
        if (!it->is_regular_file(ec)) continue;

        // Preserve user's existing bedrock_mods.json (only install default if absent)
        if (_wcsicmp(rel.wstring().c_str(), L"bedrock_mods.json") == 0 &&
            std::filesystem::is_regular_file(dstPath, ec)) {
            continue;
        }

        DWORD copyErr = ERROR_SUCCESS;
        if (!CopyFileWithRetryAndRenameAside(it->path(), dstPath, copyErr)) {
            failedRel = rel;
            failedErr = copyErr;
            break;
        }
        ++copiedCount;
    }

    if (ec && failedRel.empty()) {
        failedRel = L"<directory scan>";
        failedErr = static_cast<DWORD>(ec.value());
    }

    if (!failedRel.empty()) {
        AppendUnifiedLog(logsDir, "UPDATER", "ERROR",
                         "Failed to copy " + WideToUtf8(failedRel.wstring()) +
                         " (Win32 err=" + std::to_string(failedErr) + ")");
        if (!noRelaunch) {
            const std::wstring msg =
                L"Update failed while replacing:\n" + failedRel.wstring() +
                L"\n\nWin32 error code: " + std::to_wstring(failedErr) +
                L"\n\nMake sure Minecraft Bedrock and all BedrockInjector windows are closed, and that the install folder is writable (not blocked by antivirus or OneDrive).\n"
                L"The downloaded update files remain in:\n" + srcRoot.wstring();
            MessageBoxW(nullptr, msg.c_str(), L"BedrockLauncher — Update Failed", MB_OK | MB_ICONERROR);
        }
        return 1;
    }

    AppendUnifiedLog(logsDir, "UPDATER", "INFO",
                     "Applied update cleanly (" + std::to_string(copiedCount) + " files updated).");

    if (!noRelaunch) {
        const auto dstLauncher = dstRoot / L"BedrockLauncher.exe";
        std::wstring cmd = QuoteWindowsArg(dstLauncher.wstring());
        if (!stagingDir.empty()) {
            cmd += L" --cleanup-staging " + QuoteWindowsArg(stagingDir.wstring()) +
                   L" --cleanup-pid " + std::to_wstring(GetCurrentProcessId());
        }
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (CreateProcessW(dstLauncher.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0u,
                           nullptr, dstRoot.c_str(), &si, &pi)) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else {
            const DWORD err = GetLastError();
            AppendUnifiedLog(logsDir, "UPDATER", "ERROR",
                             "Update succeeded but failed to relaunch BedrockLauncher.exe (Win32 err=" + std::to_string(err) + ")");
            const std::wstring msg =
                L"Update installed, but BedrockLauncher.exe could not be restarted automatically (Win32 err=" +
                std::to_wstring(err) + L"). Please reopen BedrockLauncher.exe manually.";
            MessageBoxW(nullptr, msg.c_str(), L"BedrockLauncher — Update", MB_OK | MB_ICONWARNING);
        }
    }
    return 0;
}

struct CleanupStagingParam {
    std::filesystem::path rootDir;
    std::filesystem::path stagingDir;
    DWORD                 waitPid = 0u;
};

DWORD WINAPI CleanupStagingWorkerThread(LPVOID param) {
    std::unique_ptr<CleanupStagingParam> p(static_cast<CleanupStagingParam*>(param));
    if (!p) return 0u;

    if (p->waitPid != 0u) {
        if (HANDLE hWait = OpenProcess(SYNCHRONIZE, FALSE, p->waitPid)) {
            WaitForSingleObject(hWait, 15000u);
            CloseHandle(hWait);
        }
    }

    std::error_code ec;
    // Security guard: only delete a staging dir named "_update_staging" directly inside rootDir
    if (!p->stagingDir.empty() && _wcsicmp(p->stagingDir.filename().wstring().c_str(), L"_update_staging") == 0) {
        const auto canonParent = std::filesystem::weakly_canonical(p->stagingDir.parent_path(), ec);
        const auto canonRoot   = std::filesystem::weakly_canonical(p->rootDir, ec);
        if (!ec && _wcsicmp(canonParent.wstring().c_str(), canonRoot.wstring().c_str()) == 0) {
            for (int attempt = 0; attempt < 15; ++attempt) {
                std::filesystem::remove_all(p->stagingDir, ec);
                if (!std::filesystem::exists(p->stagingDir, ec)) break;
                Sleep(250u);
            }
        }
    }

    // Remove any *.old / *.old.<pid> backups left from rename-aside replacement
    const std::filesystem::path scanDirs[] = { p->rootDir, p->rootDir / L"VibrantPT", p->rootDir / L"BedrockLOD" };
    for (const auto& dir : scanDirs) {
        if (!std::filesystem::is_directory(dir, ec)) continue;
        for (const auto& e : std::filesystem::directory_iterator(dir, ec)) {
            if (!e.is_regular_file(ec)) continue;
            const std::wstring fn = e.path().filename().wstring();
            const bool isOld = (fn.size() > 4u && _wcsicmp(fn.c_str() + fn.size() - 4u, L".old") == 0) ||
                               (fn.find(L".old.") != std::wstring::npos);
            if (isOld) {
                std::filesystem::remove(e.path(), ec);
            }
        }
    }
    return 0u;
}

struct LaunchWorkerResult {
    bool         ok = false;
    std::wstring status;
};

struct UpdateCheckWorkerParam {
    HWND hwnd   = nullptr;
    bool manual = false;
};

struct UpdateCheckWorkerResult {
    bool              ok     = false;
    bool              manual = false;
    GithubReleaseInfo rel;
    std::wstring      err;
};

struct UpdateApplyWorkerResult {
    bool                  ok = false;
    std::wstring          status;
    std::filesystem::path updaterExe;
    std::filesystem::path payloadRoot;
    std::filesystem::path stagingDir;
};

DWORD WINAPI UpdateCheckWorkerThread(LPVOID param) {
    std::unique_ptr<UpdateCheckWorkerParam> p(static_cast<UpdateCheckWorkerParam*>(param));
    auto* res = new UpdateCheckWorkerResult();
    res->manual = p->manual;

    const std::string apiUrl = "https://api.github.com/repos/" + g_State.updateRepo + "/releases/latest";
    std::string body;
    std::wstring err;
    if (WinHttpFetchGithub(apiUrl, L"application/vnd.github+json", 6000u, &body, nullptr,
                           2u * 1024u * 1024u, nullptr, 0u, err)) {
        if (ParseGithubReleaseJson(body, res->rel)) {
            res->ok = true;
        } else {
            res->err = L"Failed to parse GitHub release metadata.";
        }
    } else {
        res->err = err;
    }

    if (p->hwnd != nullptr && IsWindow(p->hwnd)) {
        PostMessageW(p->hwnd, kMsgUpdateCheckDone, 0, reinterpret_cast<LPARAM>(res));
    } else {
        delete res;
    }
    return 0u;
}

DWORD WINAPI UpdateApplyWorkerThread(LPVOID param) {
    HWND hwnd = static_cast<HWND>(param);
    auto* res = new UpdateApplyWorkerResult();

    const GithubReleaseInfo rel = g_State.latestRelease;
    std::error_code ec;
    const auto stagingDir = g_State.rootDir / L"_update_staging";
    const auto zipFile    = stagingDir / L"update.zip";
    const auto extractDir = stagingDir / L"extracted";
    std::filesystem::remove_all(stagingDir, ec);
    std::filesystem::create_directories(extractDir, ec);

    if (IsProcessRunningByName(L"Minecraft.Windows.exe")) {
        res->status = L"Close Minecraft Bedrock before installing the update.";
        PostMessageW(hwnd, kMsgUpdateApplyDone, 0, reinterpret_cast<LPARAM>(res));
        return 0u;
    }
    if (rel.zipUrl.empty()) {
        res->status = L"Release " + Utf8ToWide(rel.tagName) + L" has no ZIP asset attached.";
        PostMessageW(hwnd, kMsgUpdateApplyDone, 0, reinterpret_cast<LPARAM>(res));
        return 0u;
    }

    // 1. Download ZIP asset via WinHTTP (strict GitHub HTTPS host allowlist)
    AppendUnifiedLog(g_State.logsDir, "UPDATER", "INFO",
                     "Starting update download for " + rel.tagName + " (" + rel.zipName + ")");
    std::wstring dlErr;
    if (!WinHttpFetchGithub(rel.zipUrl, L"application/octet-stream", 15000u, nullptr, &zipFile,
                            512u * 1024u * 1024u, hwnd, kMsgUpdateProgress, dlErr)) {
        res->status = dlErr.empty() ? L"Update download failed." : dlErr;
        AppendUnifiedLog(g_State.logsDir, "UPDATER", "ERROR", "Download failed: " + WideToUtf8(res->status));
        std::filesystem::remove_all(stagingDir, ec);
        PostMessageW(hwnd, kMsgUpdateApplyDone, 0, reinterpret_cast<LPARAM>(res));
        return 0u;
    }

    // 2. Verify SHA-256 against SHA256SUMS.txt if published alongside the release
    if (!rel.sumsUrl.empty()) {
        PostMessageW(hwnd, kMsgUpdateStage, 0, reinterpret_cast<LPARAM>(L"Verifying SHA-256 checksum..."));
        std::string sumsTxt;
        std::wstring sumsErr;
        if (WinHttpFetchGithub(rel.sumsUrl, L"text/plain", 10000u, &sumsTxt, nullptr,
                               512u * 1024u, nullptr, 0u, sumsErr)) {
            std::string expectedHex;
            if (ExtractExpectedSha256(sumsTxt, rel.zipName, expectedHex)) {
                std::string actualHex;
                if (!ComputeFileSha256Hex(zipFile, actualHex) || actualHex != expectedHex) {
                    res->status = L"Update aborted: SHA-256 checksum verification failed!";
                    AppendUnifiedLog(g_State.logsDir, "UPDATER", "ERROR",
                                     "SHA-256 mismatch (expected=" + expectedHex + " actual=" + actualHex + ")");
                    std::filesystem::remove_all(stagingDir, ec);
                    PostMessageW(hwnd, kMsgUpdateApplyDone, 0, reinterpret_cast<LPARAM>(res));
                    return 0u;
                }
                AppendUnifiedLog(g_State.logsDir, "UPDATER", "INFO", "SHA-256 verified: " + actualHex);
            }
        }
    }

    // 3. Extract ZIP via .NET ZipFile (fast, UTF-16 safe via env vars), falling back to Expand-Archive
    PostMessageW(hwnd, kMsgUpdateStage, 0, reinterpret_cast<LPARAM>(L"Extracting update archive..."));
    SetEnvironmentVariableW(L"BI_UPD_ZIP", zipFile.c_str());
    SetEnvironmentVariableW(L"BI_UPD_DST", extractDir.c_str());
    const std::wstring psExe = ResolvePowerShellExe();
    const std::wstring fastExtract =
        L"$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "
        L"Add-Type -AssemblyName System.IO.Compression.FileSystem; "
        L"if (Test-Path -LiteralPath $env:BI_UPD_DST) { Remove-Item -LiteralPath $env:BI_UPD_DST -Recurse -Force }; "
        L"[System.IO.Compression.ZipFile]::ExtractToDirectory($env:BI_UPD_ZIP, $env:BI_UPD_DST)";
    DWORD psExitCode = 1u;
    bool extractOk = RunPowerShellHidden(psExe, fastExtract, stagingDir, 180000u, &psExitCode);
    if (!extractOk) {
        std::filesystem::create_directories(extractDir, ec);
        const std::wstring fallbackExtract =
            L"$ProgressPreference='SilentlyContinue'; "
            L"Expand-Archive -LiteralPath $env:BI_UPD_ZIP -DestinationPath $env:BI_UPD_DST -Force";
        extractOk = RunPowerShellHidden(psExe, fallbackExtract, stagingDir, 180000u, &psExitCode);
    }
    if (!extractOk) {
        res->status = L"Failed to extract update ZIP archive (PowerShell exit code " + std::to_wstring(psExitCode) + L").";
        AppendUnifiedLog(g_State.logsDir, "UPDATER", "ERROR", WideToUtf8(res->status));
        std::filesystem::remove_all(stagingDir, ec);
        PostMessageW(hwnd, kMsgUpdateApplyDone, 0, reinterpret_cast<LPARAM>(res));
        return 0u;
    }

    // Resolve payload root (flat archive or single top-level directory)
    std::filesystem::path payloadRoot = extractDir;
    if (!std::filesystem::is_regular_file(payloadRoot / L"BedrockLauncher.exe", ec)) {
        for (const auto& entry : std::filesystem::directory_iterator(extractDir, ec)) {
            if (entry.is_directory(ec) && std::filesystem::is_regular_file(entry.path() / L"BedrockLauncher.exe", ec)) {
                payloadRoot = entry.path();
                break;
            }
        }
    }
    if (!std::filesystem::is_regular_file(payloadRoot / L"BedrockLauncher.exe", ec) ||
        !std::filesystem::is_regular_file(payloadRoot / L"BedrockInjector.exe", ec)) {
        res->status = L"Invalid update package: missing BedrockLauncher.exe / BedrockInjector.exe.";
        AppendUnifiedLog(g_State.logsDir, "UPDATER", "ERROR", WideToUtf8(res->status));
        std::filesystem::remove_all(stagingDir, ec);
        PostMessageW(hwnd, kMsgUpdateApplyDone, 0, reinterpret_cast<LPARAM>(res));
        return 0u;
    }

    // Write version.txt inside payload if not already packaged
    if (!std::filesystem::is_regular_file(payloadRoot / L"version.txt", ec)) {
        WriteUtf8File(payloadRoot / L"version.txt", rel.cleanVer + "\n");
    }

    // 4. Copy this GUI executable to _update_staging\BedrockUpdater.exe and invoke it in native --apply-update mode.
    //    This avoids cmd.exe, CREATE_NO_WINDOW|DETACHED_PROCESS console flashes, AutoRun hooks, PATH/find conflicts,
    //    and ANSI/OEM codepage / '%' path corruption completely.
    const auto selfExe    = GetSelfExePath();
    const auto updaterExe = stagingDir / L"BedrockUpdater.exe";
    if (selfExe.empty() || !CopyFileW(selfExe.c_str(), updaterExe.c_str(), FALSE)) {
        const DWORD err = GetLastError();
        res->status = L"Failed to stage native updater binary (Win32 err=" + std::to_wstring(err) + L").";
        AppendUnifiedLog(g_State.logsDir, "UPDATER", "ERROR", WideToUtf8(res->status));
        std::filesystem::remove_all(stagingDir, ec);
        PostMessageW(hwnd, kMsgUpdateApplyDone, 0, reinterpret_cast<LPARAM>(res));
        return 0u;
    }

    res->ok          = true;
    res->updaterExe  = updaterExe;
    res->payloadRoot = payloadRoot;
    res->stagingDir  = stagingDir;
    res->status      = L"Installing update " + Utf8ToWide(rel.tagName) + L" and restarting launcher...";
    PostMessageW(hwnd, kMsgUpdateApplyDone, 0, reinterpret_cast<LPARAM>(res));
    return 0u;
}

DWORD WINAPI LaunchWorkerThread(LPVOID param) {
    HWND hwnd = static_cast<HWND>(param);
    auto* res = new LaunchWorkerResult();
    res->ok = LaunchAndMonitor(false, res->status);
    if (hwnd != nullptr && IsWindow(hwnd)) {
        PostMessageW(hwnd, kMsgLaunchDone, 0, reinterpret_cast<LPARAM>(res));
    } else {
        delete res;
    }
    return 0u;
}

void RefreshUiControls() {
    if (g_State.hwnd == nullptr) return;
    CheckDlgButton(g_State.hwnd, kIdChkVibrantPt,  g_State.enableVibrantPt  ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(g_State.hwnd, kIdChkBedrockLod, g_State.enableBedrockLod ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(g_State.hwnd, kIdChkLodShadows, g_State.lodDistantShadows ? BST_CHECKED : BST_UNCHECKED);

    const std::wstring titleText = L"BedrockLauncher v" + Utf8ToWide(g_State.installedVersion) + L"  |  VibrantPT + LOD";
    SetDlgItemTextW(g_State.hwnd, kIdLblTitle, titleText.c_str());

    HWND updBtn = GetDlgItem(g_State.hwnd, kIdBtnUpdate);
    if (updBtn != nullptr) {
        if (g_State.latestRelease.hasUpdate) {
            const std::wstring lbl = L"Update to " + Utf8ToWide(g_State.latestRelease.tagName);
            SetWindowTextW(updBtn, lbl.c_str());
        } else {
            SetWindowTextW(updBtn, L"Check Updates");
        }
        EnableWindow(updBtn, g_State.updateBusy ? FALSE : TRUE);
    }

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

std::string RedactPersonalPaths(std::string text) {
    char userBuf[256]{};
    const DWORD n = GetEnvironmentVariableA("USERNAME", userBuf, static_cast<DWORD>(sizeof(userBuf)));
    if (n == 0u || n >= sizeof(userBuf)) return text;
    std::string user(userBuf, n);
    if (user.size() < 2u) return text;
    std::string userLower = user;
    std::transform(userLower.begin(), userLower.end(), userLower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    // Case-insensitive replace of "\Users\<username>" or "/Users/<username>"
    const std::string needles[2] = { "\\users\\" + userLower, "/users/" + userLower };
    const char*       repls[2]   = { "\\Users\\<USER>",       "/Users/<USER>" };
    std::string lower = text;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    for (int k = 0; k < 2; ++k) {
        size_t pos = 0u;
        while ((pos = lower.find(needles[k], pos)) != std::string::npos) {
            text.replace(pos, needles[k].size(), repls[k]);
            lower.replace(pos, needles[k].size(), repls[k]);
            pos += std::strlen(repls[k]);
        }
    }
    return text;
}

std::string UrlEncodeComponent(const std::string& in) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(in.size() * 3u / 2u);
    for (unsigned char c : in) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4u) & 0xFu]);
            out.push_back(kHex[c & 0xFu]);
        }
    }
    return out;
}

bool CopyUtf8ToClipboard(HWND hwnd, const std::string& utf8) {
    const std::wstring w = Utf8ToWide(utf8);
    if (w.empty() || !OpenClipboard(hwnd)) return false;
    EmptyClipboard();
    const SIZE_T bytes = (w.size() + 1u) * sizeof(wchar_t);
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (hMem == nullptr) {
        CloseClipboard();
        return false;
    }
    if (void* dst = GlobalLock(hMem)) {
        std::memcpy(dst, w.c_str(), bytes);
        GlobalUnlock(hMem);
    }
    SetClipboardData(CF_UNICODETEXT, hMem);
    CloseClipboard();
    return true;
}

std::vector<std::string> ReadFileLinesCapped(const std::filesystem::path& path, size_t maxBytesTail = 512u * 1024u) {
    std::vector<std::string> lines;
    std::ifstream in(path, std::ios::in | std::ios::binary);
    if (!in.is_open()) return lines;
    in.seekg(0, std::ios::end);
    const std::streamoff sz = in.tellg();
    if (sz <= 0) return lines;
    if (static_cast<uint64_t>(sz) > maxBytesTail) {
        in.seekg(sz - static_cast<std::streamoff>(maxBytesTail), std::ios::beg);
        std::string discard;
        std::getline(in, discard); // align to next full line
    } else {
        in.seekg(0, std::ios::beg);
    }
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
    }
    return lines;
}

std::vector<std::string> ReadFileHeadLines(const std::filesystem::path& path, size_t maxLines = 80u) {
    std::vector<std::string> lines;
    std::ifstream in(path, std::ios::in | std::ios::binary);
    if (!in.is_open()) return lines;
    std::string line;
    while (lines.size() < maxLines && std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
    }
    return lines;
}

std::vector<std::string> FilterMatchingTail(
    const std::vector<std::string>& lines,
    const std::vector<const char*>& patterns,
    size_t                          maxKeep
) {
    std::vector<std::string> hits;
    for (const auto& l : lines) {
        for (const char* pat : patterns) {
            if (l.find(pat) != std::string::npos) {
                hits.push_back(l);
                break;
            }
        }
    }
    if (hits.size() > maxKeep) {
        hits.erase(hits.begin(), hits.begin() + static_cast<ptrdiff_t>(hits.size() - maxKeep));
    }
    return hits;
}

std::string ProbeHardwareSummary(std::string& outPrimaryGpu) {
    outPrimaryGpu = "Unknown GPU";
    std::ostringstream oss;

    IDXGIFactory1* fac = nullptr;
    uint64_t bestVram = 0ull;
    if (SUCCEEDED(CreateDXGIFactory1(__uuidof(IDXGIFactory1), reinterpret_cast<void**>(&fac))) && fac != nullptr) {
        for (UINT i = 0u;; ++i) {
            IDXGIAdapter1* adp = nullptr;
            if (fac->EnumAdapters1(i, &adp) == DXGI_ERROR_NOT_FOUND) break;
            if (adp == nullptr) continue;
            DXGI_ADAPTER_DESC1 desc{};
            if (SUCCEEDED(adp->GetDesc1(&desc)) && (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) == 0u) {
                char nameBuf[256]{};
                WideCharToMultiByte(CP_UTF8, 0, desc.Description, -1, nameBuf, static_cast<int>(sizeof(nameBuf)), nullptr, nullptr);
                const uint64_t dedMb = desc.DedicatedVideoMemory / (1024ull * 1024ull);
                const uint64_t shdMb = desc.SharedSystemMemory / (1024ull * 1024ull);
                oss << "- GPU[" << i << "]: " << nameBuf << " (Dedicated VRAM: " << dedMb << " MB, Shared: " << shdMb << " MB)\n";
                if (desc.DedicatedVideoMemory >= bestVram) {
                    bestVram = desc.DedicatedVideoMemory;
                    outPrimaryGpu = nameBuf;
                }
            }
            adp->Release();
        }
        fac->Release();
    }

    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        oss << "- RAM: " << (ms.ullAvailPhys / (1024ull * 1024ull)) << " MB free / "
            << (ms.ullTotalPhys / (1024ull * 1024ull)) << " MB total\n";
    }
    oss << "- CPU Cores (logical): " << si.dwNumberOfProcessors << "\n";
    oss << "- Suite Version: v" << g_State.installedVersion << "\n";
    oss << "- Mods Enabled: VibrantPT=" << (g_State.enableVibrantPt ? "ON" : "OFF")
        << ", BedrockLOD=" << (g_State.enableBedrockLod ? "ON" : "OFF") << "\n";
    if (!g_State.peStatusText.empty()) {
        oss << "- Bedrock Target: " << WideToUtf8(g_State.peStatusText) << "\n";
    }
    return oss.str();
}

void HandleSubmitLogs(HWND hwnd) {
    SetDlgItemTextW(hwnd, kIdLblStatus, L"Collecting & redacting telemetry logs...");
    std::string primaryGpu;
    const std::string hwBlock = ProbeHardwareSummary(primaryGpu);

    const auto calibPath  = g_State.logsDir / L"vibrantpt_calibration.log";
    const auto calibHead  = ReadFileHeadLines(calibPath, 80u);
    const auto calibLines = ReadFileLinesCapped(calibPath);
    const auto hitchLines = ReadFileLinesCapped(g_State.logsDir / L"vibrantpt_hitch.log");
    const auto injLines   = ReadFileLinesCapped(g_State.logsDir / L"bedrockinjector.log");
    const auto crashLines = ReadFileLinesCapped(g_State.logsDir / L"bedrockinjector_crash.log");

    auto vptHw       = FilterMatchingTail(calibLines, { "[VPT_HW]" }, 2u);
    if (vptHw.empty()) vptHw = FilterMatchingTail(calibHead, { "[VPT_HW]" }, 2u);
    auto vptSettings = FilterMatchingTail(calibLines, { "[VPT_SETTINGS]" }, 4u);
    if (vptSettings.empty()) vptSettings = FilterMatchingTail(calibHead, { "[VPT_SETTINGS]" }, 4u);
    const auto vptPerf     = FilterMatchingTail(calibLines, { "[VPT_PERF]", "[VPT_PERF_FINAL]" }, 12u);
    const auto vptPerfIdle = vptPerf.empty() ? FilterMatchingTail(calibLines, { "[VPT_PERF_IDLE]" }, 4u) : std::vector<std::string>{};
    auto vptMeta     = FilterMatchingTail(calibLines, { "[SL_FEATURES]", "[SWAPCHAIN_DESC]", "[PRESENT_PACE]", "[D3D12_DEVICE_REMOVED]", "[BLAS_STAGE_FAIL]", "[RD_SPLICE_WARN]" }, 8u);
    if (vptMeta.empty()) vptMeta = FilterMatchingTail(calibHead, { "[SL_FEATURES]", "[SWAPCHAIN_DESC]", "[PRESENT_PACE]" }, 4u);
    const auto lodStats    = FilterMatchingTail(injLines,   { "[HorizonStats]", "[HorizonShadow]", "[HorizonRenderer]", "[LodGpuArena]" }, 8u);
    const auto injErrors   = FilterMatchingTail(injLines,   { "[ERROR]", "[WARN]", "FAILED", "crash", "Exception" }, 12u);

    std::ostringstream summary;
    summary << "### System & Suite\n" << hwBlock << "\n";
    if (!vptHw.empty() || !vptSettings.empty()) {
        summary << "### VibrantPT Hardware & Settings\n```text\n";
        for (const auto& l : vptHw)       summary << l << "\n";
        for (const auto& l : vptSettings) summary << l << "\n";
        summary << "```\n\n";
    }
    if (!vptPerf.empty()) {
        summary << "### VibrantPT Performance Telemetry (`[VPT_PERF]`)\n```text\n";
        for (const auto& l : vptPerf) summary << l << "\n";
        summary << "```\n\n";
    } else if (!vptPerfIdle.empty()) {
        summary << "### VibrantPT Idle / Low-Power Telemetry (`[VPT_PERF_IDLE]`)\n```text\n";
        for (const auto& l : vptPerfIdle) summary << l << "\n";
        summary << "```\n\n";
    }
    if (!lodStats.empty()) {
        summary << "### BedrockLOD Telemetry (`[HorizonStats]`)\n```text\n";
        for (const auto& l : lodStats) summary << l << "\n";
        summary << "```\n\n";
    }
    if (!hitchLines.empty()) {
        summary << "### Recent Hitches (" << hitchLines.size() << " logged)\n```text\n";
        const size_t start = (hitchLines.size() > 8u) ? (hitchLines.size() - 8u) : 0u;
        for (size_t i = start; i < hitchLines.size(); ++i) summary << hitchLines[i] << "\n";
        summary << "```\n\n";
    }
    if (!vptMeta.empty() || !injErrors.empty()) {
        summary << "### Diagnostics / Warnings\n```text\n";
        for (const auto& l : vptMeta)   summary << l << "\n";
        for (const auto& l : injErrors) summary << l << "\n";
        summary << "```\n\n";
    }
    if (!crashLines.empty()) {
        summary << "### Crash Log Tail\n```text\n";
        const size_t start = (crashLines.size() > 25u) ? (crashLines.size() - 25u) : 0u;
        for (size_t i = start; i < crashLines.size(); ++i) summary << crashLines[i] << "\n";
        summary << "```\n\n";
    }
    if (vptPerf.empty() && lodStats.empty() && hitchLines.empty() && injLines.empty()) {
        summary << "_No in-world telemetry found yet. Launch Minecraft Bedrock, enter a world for ~15 seconds, then click Submit Logs again._\n\n";
    }
    summary << "### Notes (optional)\n_Describe what you were doing / FPS observed:_\n";

    const std::string redactedSummary = RedactPersonalPaths(summary.str());

    // Build full redacted bundle file in logs\diagnostic_report_YYYYMMDD_HHMMSS.txt
    SYSTEMTIME st{};
    GetLocalTime(&st);
    wchar_t fname[96]{};
    swprintf_s(fname, L"diagnostic_report_%04u%02u%02u_%02u%02u%02u.txt",
               st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    const std::filesystem::path reportPath = g_State.logsDir / fname;

    {
        std::ostringstream full;
        full << "=== BedrockInjector Suite Diagnostic Report (Redacted) ===\n\n";
        full << redactedSummary << "\n";

        auto appendFileSection = [&](const char* title, const std::filesystem::path& p, size_t maxTailLines) {
            const auto ls = ReadFileLinesCapped(p);
            if (ls.empty()) return;
            full << "=== " << title << " (last " << std::min(ls.size(), maxTailLines) << " of " << ls.size() << " lines) ===\n";
            const size_t beg = (ls.size() > maxTailLines) ? (ls.size() - maxTailLines) : 0u;
            for (size_t i = beg; i < ls.size(); ++i) {
                full << RedactPersonalPaths(ls[i]) << "\n";
            }
            full << "\n";
        };
        appendFileSection("bedrock_mods.json", g_State.manifestPath, 100u);
        appendFileSection("vibrantpt_settings.json", g_State.vptSettingsPath, 200u);
        appendFileSection("bedrocklod_settings.json", g_State.lodSettingsPath, 100u);
        appendFileSection("vibrantpt_calibration.log", g_State.logsDir / L"vibrantpt_calibration.log", 120u);
        appendFileSection("vibrantpt_hitch.log", g_State.logsDir / L"vibrantpt_hitch.log", 60u);
        appendFileSection("bedrockinjector.log", g_State.logsDir / L"bedrockinjector.log", 120u);
        appendFileSection("bedrockinjector_crash.log", g_State.logsDir / L"bedrockinjector_crash.log", 120u);

        std::ofstream out(reportPath, std::ios::out | std::ios::trunc | std::ios::binary);
        if (out.is_open()) {
            const std::string content = full.str();
            out.write(content.data(), static_cast<std::streamsize>(content.size()));
        }
    }

    const bool copied = CopyUtf8ToClipboard(hwnd, redactedSummary);

    // Pre-fill GitHub Issue URL safely within browser URL length limits (~4500 chars body)
    std::string issueBody = redactedSummary;
    if (issueBody.size() > 3600u) {
        issueBody.resize(3600u);
        issueBody += "\n```\n\n_(Truncated for URL limit — full Markdown summary is on your clipboard; press Ctrl+V or drag-drop the saved `.txt` report!)_\n";
    }
    const std::string issueTitle = "[Perf/Log Report] v" + g_State.installedVersion + " - " + primaryGpu;
    const std::string issueUrl =
        "https://github.com/" + g_State.updateRepo + "/issues/new?title=" +
        UrlEncodeComponent(issueTitle) + "&body=" + UrlEncodeComponent(issueBody);

    ShellExecuteW(hwnd, L"open", Utf8ToWide(issueUrl).c_str(), nullptr, nullptr, SW_SHOWNORMAL);

    AppendUnifiedLog(g_State.logsDir, "LAUNCHER", "INFO",
                     "Generated redacted diagnostic report: " + WideToUtf8(reportPath.filename().wstring()));
    SetDlgItemTextW(hwnd, kIdLblStatus, (L"Saved " + std::wstring(fname) + L" & opened GitHub issue.").c_str());

    std::wstring dlg =
        L"Redacted diagnostic report saved to:\n" + reportPath.wstring() +
        L"\n\n• Pre-filled GitHub Issue opened in your browser (just click Submit!).\n" +
        (copied ? L"• Full Markdown summary was also copied to your clipboard.\n" : L"") +
        L"• Your Windows username has been automatically redacted.\n\n"
        L"Would you like to open the logs folder to attach the full .txt report file?";
    if (MessageBoxW(hwnd, dlg.c_str(), L"BedrockLauncher — Submit Logs", MB_YESNO | MB_ICONINFORMATION) == IDYES) {
        const std::wstring selArg = L"/select,\"" + reportPath.wstring() + L"\"";
        ShellExecuteW(hwnd, L"open", L"explorer.exe", selArg.c_str(), nullptr, SW_SHOWNORMAL);
    }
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

        addCtrl(L"STATIC", L"BedrockLauncher  |  VibrantPT + LOD", 0, 18, 12, 344, 26, kIdLblTitle, g_State.fontTitle);
        addCtrl(L"BUTTON", L"Check Updates", BS_PUSHBUTTON, 368, 12, 130, 26, kIdBtnUpdate, g_State.fontUi);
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
        addCtrl(L"BUTTON", L"Submit Logs (Perf / Bug Report)", BS_PUSHBUTTON, 18, 396, 480, 28, kIdBtnSubmitLogs, g_State.fontBold);

        addCtrl(L"STATIC", L"Ready.", 0, 18, 432, 480, 22, kIdLblStatus, g_State.fontUi);

        RefreshUiControls();
        // Non-blocking background GitHub Release check on startup
        if (auto* p = new UpdateCheckWorkerParam{ hwnd, false }) {
            HANDLE hChk = CreateThread(nullptr, 0u, &UpdateCheckWorkerThread, p, 0u, nullptr);
            if (hChk != nullptr) CloseHandle(hChk);
            else delete p;
        }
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
            std::wstring aclErr;
            const bool fixed = RunFixPermissionsElevated(&aclErr);
            ScanState();
            RefreshUiControls();
            if (!fixed || !g_State.aclOk) {
                const std::wstring msg = !aclErr.empty()
                    ? aclErr
                    : L"Permissions check still failed after icacls. Ensure the folder is on an NTFS volume.";
                SetDlgItemTextW(hwnd, kIdLblStatus, msg.c_str());
                MessageBoxW(hwnd, msg.c_str(), L"BedrockLauncher — Permissions", MB_OK | MB_ICONERROR);
            } else {
                SetDlgItemTextW(hwnd, kIdLblStatus, L"AppContainer permissions applied successfully.");
            }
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
        } else if (id == kIdBtnSubmitLogs) {
            HandleSubmitLogs(hwnd);
        } else if (id == kIdBtnSeeder) {
            const auto seederExe = g_State.lodDir / L"BedrockLOD-Seeder.exe";
            std::error_code ec;
            if (!std::filesystem::is_regular_file(seederExe, ec)) {
                MessageBoxW(hwnd, L"BedrockLOD\\BedrockLOD-Seeder.exe not found.", L"BedrockLOD Seeder", MB_OK | MB_ICONWARNING);
            } else {
                const std::wstring params = L"/K \"\"" + seederExe.wstring() + L"\" --list --out \"" + g_State.lodCacheDir.wstring() + L"\"\"";
                ShellExecuteW(hwnd, L"open", L"cmd.exe", params.c_str(), g_State.lodDir.c_str(), SW_SHOWNORMAL);
            }
        } else if (id == kIdBtnUpdate) {
            if (g_State.updateBusy) return 0;
            if (g_State.latestRelease.hasUpdate) {
                const std::wstring prompt =
                    L"Download and install BedrockInjector Suite " + Utf8ToWide(g_State.latestRelease.tagName) +
                    L" from GitHub?\n\nInstalled: v" + Utf8ToWide(g_State.installedVersion) +
                    L"\nYour logs, LOD cache, and mod toggles will be preserved.";
                if (MessageBoxW(hwnd, prompt.c_str(), L"BedrockLauncher — Update Available", MB_YESNO | MB_ICONQUESTION) == IDYES) {
                    g_State.updateBusy = true;
                    EnableWindow(GetDlgItem(hwnd, kIdBtnLaunch), FALSE);
                    EnableWindow(GetDlgItem(hwnd, kIdBtnUpdate), FALSE);
                    SetDlgItemTextW(hwnd, kIdLblStatus, (L"Downloading " + Utf8ToWide(g_State.latestRelease.tagName) + L" from GitHub...").c_str());
                    HANDLE hUpd = CreateThread(nullptr, 0u, &UpdateApplyWorkerThread, hwnd, 0u, nullptr);
                    if (hUpd != nullptr) {
                        CloseHandle(hUpd);
                    } else {
                        g_State.updateBusy = false;
                        EnableWindow(GetDlgItem(hwnd, kIdBtnLaunch), TRUE);
                        EnableWindow(GetDlgItem(hwnd, kIdBtnUpdate), TRUE);
                        SetDlgItemTextW(hwnd, kIdLblStatus, L"Failed to start update download thread.");
                    }
                }
            } else {
                g_State.updateBusy = true;
                EnableWindow(GetDlgItem(hwnd, kIdBtnUpdate), FALSE);
                SetDlgItemTextW(hwnd, kIdLblStatus, L"Checking GitHub Releases for updates...");
                auto* p = new UpdateCheckWorkerParam{ hwnd, true };
                HANDLE hChk = CreateThread(nullptr, 0u, &UpdateCheckWorkerThread, p, 0u, nullptr);
                if (hChk != nullptr) {
                    CloseHandle(hChk);
                } else {
                    delete p;
                    g_State.updateBusy = false;
                    EnableWindow(GetDlgItem(hwnd, kIdBtnUpdate), TRUE);
                    SetDlgItemTextW(hwnd, kIdLblStatus, L"Failed to start update check thread.");
                }
            }
        } else if (id == kIdBtnLaunch) {
            // S-09: Run launch & health wait on a background worker thread so the Win32 UI stays responsive
            EnableWindow(GetDlgItem(hwnd, kIdBtnLaunch), FALSE);
            EnableWindow(GetDlgItem(hwnd, kIdBtnFixAcl), FALSE);
            SetDlgItemTextW(hwnd, kIdLblStatus, L"Launching Minecraft Bedrock & verifying mod startup...");
            HANDLE hWorker = CreateThread(nullptr, 0u, &LaunchWorkerThread, hwnd, 0u, nullptr);
            if (hWorker != nullptr) {
                CloseHandle(hWorker);
            } else {
                EnableWindow(GetDlgItem(hwnd, kIdBtnLaunch), TRUE);
                EnableWindow(GetDlgItem(hwnd, kIdBtnFixAcl), TRUE);
                SetDlgItemTextW(hwnd, kIdLblStatus, L"Failed to start launch worker thread.");
            }
        }
        return 0;
    }
    case kMsgUpdateCheckDone: {
        std::unique_ptr<UpdateCheckWorkerResult> res(reinterpret_cast<UpdateCheckWorkerResult*>(lp));
        g_State.updateBusy = false;
        if (res && res->ok) {
            g_State.latestRelease = res->rel;
            RefreshUiControls();
            if (res->rel.hasUpdate) {
                const std::wstring msg = L"Update available: " + Utf8ToWide(res->rel.tagName) +
                                         L" (installed v" + Utf8ToWide(g_State.installedVersion) + L"). Click Update to install.";
                SetDlgItemTextW(hwnd, kIdLblStatus, msg.c_str());
                AppendUnifiedLog(g_State.logsDir, "LAUNCHER", "INFO",
                                 "GitHub update available: " + res->rel.tagName + " (installed v" + g_State.installedVersion + ")");
            } else if (res->manual) {
                const std::wstring msg = L"Up to date (v" + Utf8ToWide(g_State.installedVersion) +
                                         L", latest GitHub release: " + Utf8ToWide(res->rel.tagName) + L").";
                SetDlgItemTextW(hwnd, kIdLblStatus, msg.c_str());
            }
        } else {
            RefreshUiControls();
            if (res && res->manual) {
                SetDlgItemTextW(hwnd, kIdLblStatus, res->err.empty() ? L"Update check failed." : res->err.c_str());
            }
        }
        return 0;
    }
    case kMsgUpdateProgress: {
        const uint32_t doneMb = static_cast<uint32_t>(wp);
        const uint32_t totMb  = static_cast<uint32_t>(lp);
        std::wstring msg = L"Downloading " + Utf8ToWide(g_State.latestRelease.tagName) + L": " + std::to_wstring(doneMb) + L" MB";
        if (totMb > 0u) msg += L" / " + std::to_wstring(totMb) + L" MB";
        msg += L"...";
        SetDlgItemTextW(hwnd, kIdLblStatus, msg.c_str());
        return 0;
    }
    case kMsgUpdateStage: {
        const wchar_t* stageText = reinterpret_cast<const wchar_t*>(lp);
        if (stageText != nullptr && stageText[0] != L'\0') {
            SetDlgItemTextW(hwnd, kIdLblStatus, stageText);
        }
        return 0;
    }
    case kMsgUpdateApplyDone: {
        std::unique_ptr<UpdateApplyWorkerResult> res(reinterpret_cast<UpdateApplyWorkerResult*>(lp));
        g_State.updateBusy = false;
        if (res && res->ok && !res->updaterExe.empty()) {
            SetDlgItemTextW(hwnd, kIdLblStatus, res->status.c_str());
            std::wstring cmd = QuoteWindowsArg(res->updaterExe.wstring())
                + L" --apply-update"
                + L" --pid " + std::to_wstring(GetCurrentProcessId())
                + L" --src " + QuoteWindowsArg(res->payloadRoot.wstring())
                + L" --dst " + QuoteWindowsArg(g_State.rootDir.wstring())
                + L" --stg " + QuoteWindowsArg(res->stagingDir.wstring());
            STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
            if (CreateProcessW(res->updaterExe.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0u,
                               nullptr, g_State.rootDir.c_str(), &si, &pi)) {
                AppendUnifiedLog(g_State.logsDir, "UPDATER", "INFO",
                                 "Handed off update swap to native BedrockUpdater.exe (pid=" +
                                 std::to_string(pi.dwProcessId) + ")");
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                PostQuitMessage(0);
                return 0;
            }
            const DWORD err = GetLastError();
            AppendUnifiedLog(g_State.logsDir, "UPDATER", "ERROR",
                             "Failed to launch BedrockUpdater.exe (Win32 err=" + std::to_string(err) + ")");
            EnableWindow(GetDlgItem(hwnd, kIdBtnLaunch), TRUE);
            EnableWindow(GetDlgItem(hwnd, kIdBtnUpdate), TRUE);
            const std::wstring errMsg = L"Failed to launch native updater (Win32 err=" + std::to_wstring(err) + L").";
            SetDlgItemTextW(hwnd, kIdLblStatus, errMsg.c_str());
            MessageBoxW(hwnd, errMsg.c_str(), L"BedrockLauncher — Update", MB_OK | MB_ICONERROR);
        } else {
            EnableWindow(GetDlgItem(hwnd, kIdBtnLaunch), TRUE);
            EnableWindow(GetDlgItem(hwnd, kIdBtnUpdate), TRUE);
            const std::wstring errMsg = (res && !res->status.empty()) ? res->status : L"Update failed.";
            SetDlgItemTextW(hwnd, kIdLblStatus, errMsg.c_str());
            MessageBoxW(hwnd, errMsg.c_str(), L"BedrockLauncher — Update", MB_OK | MB_ICONWARNING);
        }
        return 0;
    }
    case kMsgLaunchDone: {
        auto* res = reinterpret_cast<LaunchWorkerResult*>(lp);
        EnableWindow(GetDlgItem(hwnd, kIdBtnLaunch), TRUE);
        EnableWindow(GetDlgItem(hwnd, kIdBtnFixAcl), TRUE);
        if (res != nullptr) {
            SetDlgItemTextW(hwnd, kIdLblStatus, res->status.c_str());
            if (res->ok) {
                delete res;
                PostQuitMessage(0);
            } else {
                MessageBoxW(hwnd, res->status.c_str(), L"BedrockLauncher", MB_OK | MB_ICONERROR);
                delete res;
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

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR /*cmdLine*/, int nCmdShow) {
    using namespace bedrockinjector;
    SetProcessDPIAware();

    const auto selfExePath  = GetSelfExePath();
    g_State.rootDir         = selfExePath.parent_path();
    g_State.logsDir         = g_State.rootDir / L"logs";
    g_State.lodCacheDir     = g_State.rootDir / L"lod_cache";
    g_State.manifestPath    = g_State.rootDir / L"bedrock_mods.json";
    g_State.vptDir          = g_State.rootDir / L"VibrantPT";
    g_State.vptPacksDir     = g_State.vptDir  / L"packs";
    g_State.vptSettingsPath = g_State.logsDir / L"vibrantpt_settings.json";
    g_State.lodDir          = g_State.rootDir / L"BedrockLOD";
    g_State.lodSettingsPath = g_State.logsDir / L"bedrocklod_settings.json";

    // S-04: Match CLI flags as exact argv tokens (never substring wcsstr)
    bool fixAclsFlag     = false;
    bool silentFlag      = false;
    bool applyUpdateFlag = false;
    bool noRelaunchFlag  = false;
    DWORD updateParentPid = 0u;
    std::filesystem::path updateSrcDir;
    std::filesystem::path updateDstDir;
    std::filesystem::path updateStgDir;
    std::filesystem::path cleanupStgDir;
    DWORD cleanupWaitPid = 0u;
    int argc = 0;
    if (LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc); argv != nullptr) {
        for (int i = 1; i < argc; ++i) {
            if (std::wcscmp(argv[i], L"--fix-acls") == 0) fixAclsFlag = true;
            else if (std::wcscmp(argv[i], L"--silent") == 0) silentFlag = true;
            else if (std::wcscmp(argv[i], L"--apply-update") == 0) applyUpdateFlag = true;
            else if (std::wcscmp(argv[i], L"--no-relaunch") == 0) noRelaunchFlag = true;
            else if (std::wcscmp(argv[i], L"--pid") == 0 && i + 1 < argc) updateParentPid = static_cast<DWORD>(std::wcstoul(argv[++i], nullptr, 10));
            else if (std::wcscmp(argv[i], L"--src") == 0 && i + 1 < argc) updateSrcDir = argv[++i];
            else if (std::wcscmp(argv[i], L"--dst") == 0 && i + 1 < argc) updateDstDir = argv[++i];
            else if (std::wcscmp(argv[i], L"--stg") == 0 && i + 1 < argc) updateStgDir = argv[++i];
            else if (std::wcscmp(argv[i], L"--cleanup-staging") == 0 && i + 1 < argc) cleanupStgDir = argv[++i];
            else if (std::wcscmp(argv[i], L"--cleanup-pid") == 0 && i + 1 < argc) cleanupWaitPid = static_cast<DWORD>(std::wcstoul(argv[++i], nullptr, 10));
        }
        LocalFree(argv);
    }

    if (applyUpdateFlag) {
        return RunApplyUpdateMode(updateParentPid, updateSrcDir, updateDstDir, updateStgDir, noRelaunchFlag);
    }

    std::error_code ec;
    std::filesystem::create_directories(g_State.logsDir, ec);
    std::filesystem::create_directories(g_State.lodCacheDir, ec);

    if (!cleanupStgDir.empty()) {
        if (auto* cp = new CleanupStagingParam{ g_State.rootDir, cleanupStgDir, cleanupWaitPid }) {
            HANDLE hClean = CreateThread(nullptr, 0u, &CleanupStagingWorkerThread, cp, 0u, nullptr);
            if (hClean != nullptr) CloseHandle(hClean);
            else delete cp;
        }
    }

    if (fixAclsFlag) {
        // S-04: Verify rootDir actually belongs to a BedrockRuntime deployment before modifying ACLs
        const bool hasLauncher = std::filesystem::is_regular_file(g_State.rootDir / L"BedrockLauncher.exe", ec);
        const bool hasInjector = std::filesystem::is_regular_file(g_State.rootDir / L"BedrockInjector.dll", ec) ||
                                 std::filesystem::is_regular_file(g_State.rootDir / L"BedrockInjector.exe", ec);
        if (!hasLauncher || !hasInjector) {
            return 2;
        }
        const bool ok1 = RunIcaclsDirect(g_State.rootDir,     L"*S-1-15-2-1:(OI)(CI)(RX)");
        const bool ok2 = RunIcaclsDirect(g_State.logsDir,     L"*S-1-15-2-1:(OI)(CI)(M)");
        const bool ok3 = RunIcaclsDirect(g_State.lodCacheDir, L"*S-1-15-2-1:(OI)(CI)(M)");
        return (ok1 && ok2 && ok3) ? 0 : 1;
    }

    ScanState();

    if (silentFlag) {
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
        CW_USEDEFAULT, CW_USEDEFAULT, 532, 504,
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
