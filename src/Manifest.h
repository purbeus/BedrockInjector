#pragma once

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

namespace bedrockinjector {

struct ModManifestEntry {
    std::string id;
    std::string name;
    std::string dllRelPath;
    std::string offsetsRelPath;
    std::string logFilename;
    bool        enabled  = true;
    int         priority = 50;
};

struct ModManifest {
    int                           schemaVersion = 1;
    std::vector<ModManifestEntry> mods;
};

inline std::string ReadUtf8File(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::in | std::ios::binary);
    if (!ifs.is_open()) return {};
    std::ostringstream ss;
    ss << ifs.rdbuf();
    return ss.str();
}

inline bool WriteUtf8File(const std::filesystem::path& p, const std::string& content) {
    std::error_code ec;
    if (p.has_parent_path()) {
        std::filesystem::create_directories(p.parent_path(), ec);
    }
    const std::filesystem::path tmp = p.wstring() + L".tmp." + std::to_wstring(GetCurrentProcessId());
    {
        std::ofstream ofs(tmp, std::ios::out | std::ios::trunc | std::ios::binary);
        if (!ofs.is_open()) return false;
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        ofs.flush();
        if (!ofs.good()) {
            ofs.close();
            std::filesystem::remove(tmp, ec);
            return false;
        }
    }
    if (!MoveFileExW(tmp.c_str(), p.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::filesystem::remove(tmp, ec);
        return false;
    }
    return true;
}

inline std::string EscapeJsonString(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8u);
    for (char c : s) {
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else out.push_back(c);
    }
    return out;
}

inline bool ExtractJsonStringField(const std::string& obj, const std::string& key, std::string& out) {
    const std::string needle = "\"" + key + "\"";
    size_t pos = obj.find(needle);
    if (pos == std::string::npos) return false;
    pos = obj.find(':', pos + needle.size());
    if (pos == std::string::npos) return false;
    pos = obj.find('"', pos + 1u);
    if (pos == std::string::npos) return false;
    ++pos;
    std::string res;
    while (pos < obj.size() && obj[pos] != '"') {
        if (obj[pos] == '\\' && pos + 1u < obj.size()) {
            ++pos;
            if (obj[pos] == 'n') res.push_back('\n');
            else if (obj[pos] == 'r') res.push_back('\r');
            else if (obj[pos] == 't') res.push_back('\t');
            else res.push_back(obj[pos]);
            ++pos;
            continue;
        }
        res.push_back(obj[pos++]);
    }
    if (pos >= obj.size()) return false;
    out = std::move(res);
    return true;
}

inline bool ExtractJsonBoolField(const std::string& obj, const std::string& key, bool& out) {
    const std::string needle = "\"" + key + "\"";
    size_t pos = obj.find(needle);
    if (pos == std::string::npos) return false;
    pos = obj.find(':', pos + needle.size());
    if (pos == std::string::npos) return false;
    ++pos;
    while (pos < obj.size() && (obj[pos] == ' ' || obj[pos] == '\t' || obj[pos] == '\r' || obj[pos] == '\n')) ++pos;
    if (obj.compare(pos, 4u, "true") == 0) { out = true; return true; }
    if (obj.compare(pos, 5u, "false") == 0) { out = false; return true; }
    return false;
}

inline bool ExtractJsonIntField(const std::string& obj, const std::string& key, int& out) {
    const std::string needle = "\"" + key + "\"";
    size_t pos = obj.find(needle);
    if (pos == std::string::npos) return false;
    pos = obj.find(':', pos + needle.size());
    if (pos == std::string::npos) return false;
    ++pos;
    while (pos < obj.size() && (obj[pos] == ' ' || obj[pos] == '\t' || obj[pos] == '\r' || obj[pos] == '\n')) ++pos;
    if (pos >= obj.size()) return false;
    char* endP = nullptr;
    const long v = std::strtol(obj.c_str() + pos, &endP, 10);
    if (endP == obj.c_str() + pos) return false;
    out = static_cast<int>(v);
    return true;
}

inline ModManifest MakeDefaultManifest() {
    ModManifest m{};
    m.schemaVersion = 1;
    m.mods.push_back(ModManifestEntry{
        "bedrockinjector_host",
        "BedrockInjector Host Runtime",
        "BedrockInjector.dll",
        "offsets.json",
        "bedrockinjector_host.log",
        true,
        5
    });
    m.mods.push_back(ModManifestEntry{
        "vibrantpt",
        "VibrantPT",
        "VibrantPT\\VibrantPT.dll",
        "VibrantPT\\offsets.json",
        "vibrantpt_standalone.log",
        true,
        10
    });
    m.mods.push_back(ModManifestEntry{
        "bedrocklod",
        "BedrockLOD",
        "BedrockLOD\\BedrockLOD.dll",
        "BedrockLOD\\offsets.json",
        "bedrocklod.log",
        true,
        20
    });
    return m;
}

inline bool LoadManifest(const std::filesystem::path& path, ModManifest& out) {
    const std::string txt = ReadUtf8File(path);
    if (txt.empty()) {
        out = MakeDefaultManifest();
        return false;
    }
    out = {};
    ExtractJsonIntField(txt, "schemaVersion", out.schemaVersion);

    const size_t modsKey = txt.find("\"mods\"");
    if (modsKey == std::string::npos) {
        out = MakeDefaultManifest();
        return false;
    }
    const size_t arrStart = txt.find('[', modsKey);
    if (arrStart == std::string::npos) {
        out = MakeDefaultManifest();
        return false;
    }

    bool inStr = false;
    int  depth = 0;
    size_t objStart = std::string::npos;
    for (size_t i = arrStart + 1u; i < txt.size(); ++i) {
        const char c = txt[i];
        if (c == '"' && (i == 0u || txt[i - 1u] != '\\')) {
            inStr = !inStr;
            continue;
        }
        if (inStr) continue;
        if (c == ']' && depth == 0) break;
        if (c == '{') {
            if (depth == 0) objStart = i;
            ++depth;
        } else if (c == '}') {
            --depth;
            if (depth == 0 && objStart != std::string::npos) {
                const std::string blk = txt.substr(objStart, i - objStart + 1u);
                ModManifestEntry e{};
                ExtractJsonStringField(blk, "id", e.id);
                ExtractJsonStringField(blk, "name", e.name);
                ExtractJsonStringField(blk, "dll", e.dllRelPath);
                ExtractJsonStringField(blk, "offsets", e.offsetsRelPath);
                ExtractJsonStringField(blk, "log", e.logFilename);
                ExtractJsonBoolField(blk, "enabled", e.enabled);
                ExtractJsonIntField(blk, "priority", e.priority);
                if (!e.id.empty() && !e.dllRelPath.empty()) {
                    if (e.name.empty()) e.name = e.id;
                    out.mods.push_back(std::move(e));
                }
                objStart = std::string::npos;
            }
        }
    }

    if (out.mods.empty()) {
        out = MakeDefaultManifest();
        return false;
    }
    std::stable_sort(out.mods.begin(), out.mods.end(), [](const ModManifestEntry& a, const ModManifestEntry& b) {
        return a.priority < b.priority;
    });
    return true;
}

inline bool SaveManifest(const std::filesystem::path& path, const ModManifest& m) {
    ModManifest sorted = m;
    std::stable_sort(sorted.mods.begin(), sorted.mods.end(), [](const ModManifestEntry& a, const ModManifestEntry& b) {
        return a.priority < b.priority;
    });

    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"schemaVersion\": " << sorted.schemaVersion << ",\n";
    oss << "  \"mods\": [\n";
    for (size_t i = 0u; i < sorted.mods.size(); ++i) {
        const auto& e = sorted.mods[i];
        oss << "    {\n";
        oss << "      \"id\": \"" << EscapeJsonString(e.id) << "\",\n";
        oss << "      \"name\": \"" << EscapeJsonString(e.name) << "\",\n";
        oss << "      \"dll\": \"" << EscapeJsonString(e.dllRelPath) << "\",\n";
        oss << "      \"offsets\": \"" << EscapeJsonString(e.offsetsRelPath) << "\",\n";
        oss << "      \"log\": \"" << EscapeJsonString(e.logFilename) << "\",\n";
        oss << "      \"enabled\": " << (e.enabled ? "true" : "false") << ",\n";
        oss << "      \"priority\": " << e.priority << "\n";
        oss << "    }" << ((i + 1u < sorted.mods.size()) ? "," : "") << "\n";
    }
    oss << "  ]\n";
    oss << "}\n";
    return WriteUtf8File(path, oss.str());
}

} // namespace bedrockinjector
