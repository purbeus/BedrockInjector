#include "host/BlockVisualRegistry.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <wincodec.h>
#include <wrl/client.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <thread>

namespace bedrockinjector::host {
namespace {

constexpr uint32_t kMaxCutoutMasks = 2048u;
constexpr uint32_t kWordsPerMask   = 8u;

std::string ToLowerAscii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    return out;
}

std::string_view StripMinecraftPrefix(std::string_view s) noexcept {
    if (s.size() > 10u && s.substr(0u, 10u) == "minecraft:") s.remove_prefix(10u);
    return s;
}

bool ReadFileBytes(const std::filesystem::path& path, std::vector<uint8_t>& out) noexcept {
    out.clear();
    HANDLE h = ::CreateFileW(
        path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr
    );
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!::GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 64LL * 1024LL * 1024LL) {
        ::CloseHandle(h);
        return false;
    }
    out.resize(static_cast<size_t>(sz.QuadPart));
    DWORD rd = 0u;
    const BOOL ok = ::ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &rd, nullptr);
    ::CloseHandle(h);
    if (!ok || rd == 0u) {
        out.clear();
        return false;
    }
    out.resize(rd);
    return true;
}

std::string ReadTextFile(const std::filesystem::path& path) {
    std::vector<uint8_t> b;
    if (!ReadFileBytes(path, b) || b.empty()) return {};
    return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

struct DecodedImage {
    uint32_t             width = 0u;
    uint32_t             height = 0u;
    std::vector<uint8_t> rgba; // width * height * 4
};

bool DecodePngRgba(IWICImagingFactory* factory, const uint8_t* data, uint32_t size, DecodedImage& out) noexcept {
    out = {};
    if (!factory || !data || size < 8u) return false;
    Microsoft::WRL::ComPtr<IWICStream> stream;
    if (FAILED(factory->CreateStream(&stream))) return false;
    if (FAILED(stream->InitializeFromMemory(const_cast<BYTE*>(data), size))) return false;
    Microsoft::WRL::ComPtr<IWICBitmapDecoder> dec;
    if (FAILED(factory->CreateDecoderFromStream(stream.Get(), nullptr, WICDecodeMetadataCacheOnLoad, &dec))) return false;
    Microsoft::WRL::ComPtr<IWICBitmapFrameDecode> frame;
    if (FAILED(dec->GetFrame(0u, &frame))) return false;
    UINT w = 0u, h = 0u;
    if (FAILED(frame->GetSize(&w, &h)) || w == 0u || h == 0u || w > 1024u || h > 8192u) return false;
    Microsoft::WRL::ComPtr<IWICFormatConverter> conv;
    if (FAILED(factory->CreateFormatConverter(&conv))) return false;
    if (FAILED(conv->Initialize(frame.Get(), GUID_WICPixelFormat32bppRGBA, WICBitmapDitherTypeNone, nullptr, 0.0, WICBitmapPaletteTypeCustom))) {
        return false;
    }
    const UINT sampleH = (h > w && w <= 256u) ? w : h; // First animation frame for strip textures
    const UINT stride  = w * 4u;
    out.width  = w;
    out.height = sampleH;
    out.rgba.resize(static_cast<size_t>(stride) * sampleH);
    WICRect rc{ 0, 0, static_cast<INT>(w), static_cast<INT>(sampleH) };
    if (FAILED(conv->CopyPixels(&rc, stride, static_cast<UINT>(out.rgba.size()), out.rgba.data()))) {
        out = {};
        return false;
    }
    return true;
}

bool DecodeTgaRgba(const uint8_t* data, uint32_t size, DecodedImage& out) noexcept {
    out = {};
    if (!data || size < 18u) return false;
    const uint8_t idLen = data[0];
    const uint8_t cmType = data[1];
    const uint8_t imgType = data[2];
    const uint32_t w = static_cast<uint32_t>(data[12]) | (static_cast<uint32_t>(data[13]) << 8u);
    const uint32_t h = static_cast<uint32_t>(data[14]) | (static_cast<uint32_t>(data[15]) << 8u);
    const uint8_t bpp = data[16];
    const bool topDown = (data[17] & 0x20u) != 0u;
    if (cmType != 0u || (imgType != 2u && imgType != 10u) || w == 0u || h == 0u || w > 1024u || h > 8192u) return false;
    if (bpp != 24u && bpp != 32u) return false;
    const uint32_t bytesPerPx = bpp / 8u;
    const size_t totalPx = static_cast<size_t>(w) * static_cast<size_t>(h);
    size_t cur = 18u + idLen;
    if (cur > size) return false;
    std::vector<uint8_t> raw(totalPx * 4u, 255u);
    if (imgType == 2u) {
        if (cur + totalPx * bytesPerPx > size) return false;
        for (size_t p = 0u; p < totalPx; ++p) {
            raw[p * 4u + 0u] = data[cur + p * bytesPerPx + 2u];
            raw[p * 4u + 1u] = data[cur + p * bytesPerPx + 1u];
            raw[p * 4u + 2u] = data[cur + p * bytesPerPx + 0u];
            raw[p * 4u + 3u] = (bytesPerPx == 4u) ? data[cur + p * bytesPerPx + 3u] : 255u;
        }
    } else {
        size_t px = 0u;
        while (px < totalPx && cur < size) {
            const uint8_t hdr = data[cur++];
            const uint32_t cnt = static_cast<uint32_t>(hdr & 0x7Fu) + 1u;
            if ((hdr & 0x80u) != 0u) {
                if (cur + bytesPerPx > size) return false;
                const uint8_t b = data[cur], g = data[cur + 1], r = data[cur + 2];
                const uint8_t a = (bytesPerPx == 4u) ? data[cur + 3] : 255u;
                cur += bytesPerPx;
                for (uint32_t k = 0u; k < cnt && px < totalPx; ++k, ++px) {
                    raw[px * 4u + 0u] = r; raw[px * 4u + 1u] = g; raw[px * 4u + 2u] = b; raw[px * 4u + 3u] = a;
                }
            } else {
                if (cur + static_cast<size_t>(cnt) * bytesPerPx > size) return false;
                for (uint32_t k = 0u; k < cnt && px < totalPx; ++k, ++px) {
                    raw[px * 4u + 0u] = data[cur + 2];
                    raw[px * 4u + 1u] = data[cur + 1];
                    raw[px * 4u + 2u] = data[cur + 0];
                    raw[px * 4u + 3u] = (bytesPerPx == 4u) ? data[cur + 3] : 255u;
                    cur += bytesPerPx;
                }
            }
        }
        if (px < totalPx) return false;
    }

    const uint32_t sampleH = (h > w && w <= 256u) ? w : h;
    out.width  = w;
    out.height = sampleH;
    out.rgba.resize(static_cast<size_t>(w) * sampleH * 4u);
    for (uint32_t y = 0u; y < sampleH; ++y) {
        const uint32_t srcRow = topDown ? y : (h - 1u - y);
        std::memcpy(out.rgba.data() + static_cast<size_t>(y) * w * 4u,
                    raw.data() + static_cast<size_t>(srcRow) * w * 4u,
                    static_cast<size_t>(w) * 4u);
    }
    return true;
}

struct TexSummary {
    uint32_t avgRgb24 = 0x808080u;
    uint32_t cutoutWords[kWordsPerMask]{};
    bool     hasTransparency = false;
    bool     valid = false;
};

TexSummary AnalyzeTextureRgba(const DecodedImage& img) noexcept {
    TexSummary out{};
    if (img.width == 0u || img.height == 0u || img.rgba.size() < static_cast<size_t>(img.width) * img.height * 4u) {
        return out;
    }
    double sumR = 0.0, sumG = 0.0, sumB = 0.0, sumW = 0.0;
    double allR = 0.0, allG = 0.0, allB = 0.0;
    const size_t totalPx = static_cast<size_t>(img.width) * img.height;
    for (size_t i = 0u; i < totalPx; ++i) {
        const uint8_t r = img.rgba[i * 4u + 0u];
        const uint8_t g = img.rgba[i * 4u + 1u];
        const uint8_t b = img.rgba[i * 4u + 2u];
        const uint8_t a = img.rgba[i * 4u + 3u];
        allR += r; allG += g; allB += b;
        if (a >= 128u) {
            // Linearize before averaging so bright/dark texels blend physically without darkening
            const double w = static_cast<double>(a) / 255.0;
            sumR += std::pow(static_cast<double>(r) / 255.0, 2.2) * w;
            sumG += std::pow(static_cast<double>(g) / 255.0, 2.2) * w;
            sumB += std::pow(static_cast<double>(b) / 255.0, 2.2) * w;
            sumW += w;
        }
    }
    uint8_t outR = 128u, outG = 128u, outB = 128u;
    if (sumW > 0.5) {
        outR = static_cast<uint8_t>(std::clamp(std::lround(std::pow(sumR / sumW, 1.0 / 2.2) * 255.0), 0L, 255L));
        outG = static_cast<uint8_t>(std::clamp(std::lround(std::pow(sumG / sumW, 1.0 / 2.2) * 255.0), 0L, 255L));
        outB = static_cast<uint8_t>(std::clamp(std::lround(std::pow(sumB / sumW, 1.0 / 2.2) * 255.0), 0L, 255L));
    } else if (totalPx > 0u) {
        outR = static_cast<uint8_t>(std::clamp(std::lround(allR / totalPx), 0L, 255L));
        outG = static_cast<uint8_t>(std::clamp(std::lround(allG / totalPx), 0L, 255L));
        outB = static_cast<uint8_t>(std::clamp(std::lround(allB / totalPx), 0L, 255L));
    }
    out.avgRgb24 = (static_cast<uint32_t>(outR) << 16u) | (static_cast<uint32_t>(outG) << 8u) | static_cast<uint32_t>(outB);

    // 16x16 1-bit alpha cutout mask (exact layout matching VibrantPT CutoutAlphaAtlas!)
    uint32_t solidCount = 0u;
    for (uint32_t iy = 0u; iy < 16u; ++iy) {
        const uint32_t py = std::min(img.height - 1u, ((15u - iy) * img.height) / 16u);
        for (uint32_t ix = 0u; ix < 16u; ++ix) {
            const uint32_t px = std::min(img.width - 1u, (ix * img.width) / 16u);
            const uint8_t a = img.rgba[(static_cast<size_t>(py) * img.width + px) * 4u + 3u];
            if (a >= 128u) {
                ++solidCount;
                out.cutoutWords[iy >> 1u] |= (1u << (((iy & 1u) * 16u) + ix));
            }
        }
    }
    out.hasTransparency = (solidCount > 0u && solidCount < 256u);
    out.valid = true;
    return out;
}

uint32_t SampleColormapRgb(const DecodedImage& img, float temp, float downfall) noexcept {
    if (img.width == 0u || img.height == 0u || img.rgba.empty()) return 0x91BD59u;
    const float t = std::clamp(temp, 0.0f, 1.0f);
    const float d = std::clamp(downfall, 0.0f, 1.0f) * t;
    const uint32_t px = static_cast<uint32_t>(std::clamp(std::lround((1.0f - t) * static_cast<float>(img.width - 1u)), 0L, static_cast<long>(img.width - 1u)));
    const uint32_t py = static_cast<uint32_t>(std::clamp(std::lround((1.0f - d) * static_cast<float>(img.height - 1u)), 0L, static_cast<long>(img.height - 1u)));
    const size_t idx = (static_cast<size_t>(py) * img.width + px) * 4u;
    return (static_cast<uint32_t>(img.rgba[idx]) << 16u) |
           (static_cast<uint32_t>(img.rgba[idx + 1u]) << 8u) |
           static_cast<uint32_t>(img.rgba[idx + 2u]);
}

// Parse active pack UUIDs from global_resource_packs.json or world_resource_packs.json
// Returns UUIDs in priority order (lowest -> highest, reversed from JSON top-down order).
std::vector<std::string> ParsePackOrderUuids(const std::filesystem::path& jsonPath) {
    const std::string txt = ReadTextFile(jsonPath);
    if (txt.empty()) return {};
    std::vector<std::string> uuids;
    size_t pos = 0u;
    while ((pos = txt.find("\"pack_id\"", pos)) != std::string::npos) {
        size_t q0 = txt.find('\"', pos + 9u);
        if (q0 == std::string::npos) break;
        size_t q1 = txt.find('\"', q0 + 1u);
        if (q1 == std::string::npos) break;
        uuids.push_back(ToLowerAscii(std::string_view(txt).substr(q0 + 1u, q1 - q0 - 1u)));
        pos = q1 + 1u;
    }
    std::reverse(uuids.begin(), uuids.end()); // Last-applied wins
    return uuids;
}

std::string ExtractManifestHeaderUuid(const std::filesystem::path& manifestPath) {
    const std::string txt = ReadTextFile(manifestPath);
    if (txt.empty()) return {};
    size_t hdr = txt.find("\"header\"");
    if (hdr == std::string::npos) hdr = 0u;
    size_t up = txt.find("\"uuid\"", hdr);
    if (up == std::string::npos) return {};
    size_t q0 = txt.find('\"', up + 6u);
    if (q0 == std::string::npos) return {};
    size_t q1 = txt.find('\"', q0 + 1u);
    if (q1 == std::string::npos) return {};
    return ToLowerAscii(std::string_view(txt).substr(q0 + 1u, q1 - q0 - 1u));
}

void IndexPackDirectoryByUuid(const std::filesystem::path& rootDir, std::unordered_map<std::string, std::filesystem::path>& uuidToDir, int maxDepth = 2) {
    std::error_code ec;
    if (!std::filesystem::is_directory(rootDir, ec) || maxDepth <= 0) return;
    for (const auto& ent : std::filesystem::directory_iterator(rootDir, ec)) {
        if (!ent.is_directory(ec)) continue;
        const auto mf = ent.path() / L"manifest.json";
        if (std::filesystem::is_regular_file(mf, ec)) {
            const std::string uuid = ExtractManifestHeaderUuid(mf);
            if (!uuid.empty()) uuidToDir[uuid] = ent.path();
        } else if (maxDepth > 1) {
            IndexPackDirectoryByUuid(ent.path(), uuidToDir, maxDepth - 1);
        }
    }
}

std::filesystem::path FindVanillaPacksDir() noexcept {
    wchar_t exePath[MAX_PATH]{};
    if (::GetModuleFileNameW(nullptr, exePath, MAX_PATH) > 0u) {
        std::filesystem::path p = std::filesystem::path(exePath).parent_path() / L"data" / L"resource_packs";
        std::error_code ec;
        if (std::filesystem::is_directory(p, ec)) return p;
    }
    std::filesystem::path fb = L"C:\\XboxGames\\Minecraft for Windows\\Content\\data\\resource_packs";
    std::error_code ec;
    if (std::filesystem::is_directory(fb, ec)) return fb;
    return {};
}

std::filesystem::path FindComMojangUsersDir() noexcept {
    wchar_t appData[MAX_PATH]{};
    if (::GetEnvironmentVariableW(L"APPDATA", appData, MAX_PATH) > 0u) {
        std::filesystem::path p = std::filesystem::path(appData) / L"Minecraft Bedrock" / L"Users";
        std::error_code ec;
        if (std::filesystem::is_directory(p, ec)) return p;
    }
    return {};
}

// Parse lightweight terrain_texture.json: maps texture_key -> first block texture stem
void ParseTerrainTextureJson(const std::string& txt, std::unordered_map<std::string, std::string>& keyToStem) {
    size_t td = txt.find("\"texture_data\"");
    if (td == std::string::npos) return;
    size_t pos = txt.find('{', td);
    if (pos == std::string::npos) return;
    ++pos;
    int depth = 1;
    std::string curKey;
    while (pos < txt.size() && depth > 0) {
        const char c = txt[pos];
        if (c == '{') { ++depth; ++pos; }
        else if (c == '}') { --depth; ++pos; }
        else if (c == '\"') {
            size_t endQ = pos + 1u;
            while (endQ < txt.size() && txt[endQ] != '\"') {
                if (txt[endQ] == '\\' && endQ + 1u < txt.size()) ++endQ;
                ++endQ;
            }
            std::string tok = txt.substr(pos + 1u, endQ - pos - 1u);
            pos = (endQ < txt.size()) ? (endQ + 1u) : txt.size();
            if (depth == 1) {
                curKey = ToLowerAscii(tok);
            } else if (depth >= 2 && !curKey.empty() && tok.rfind("textures/blocks/", 0) == 0) {
                std::string stem = tok.substr(16u);
                if (const size_t dot = stem.find_last_of('.'); dot != std::string::npos) stem.erase(dot);
                if (const size_t sl = stem.find_last_of("/\\"); sl != std::string::npos) stem.erase(0u, sl + 1u);
                if (!stem.empty()) {
                    if (keyToStem.find(curKey) == keyToStem.end()) {
                        keyToStem[curKey] = ToLowerAscii(stem);
                    }
                }
            }
        } else {
            ++pos;
        }
    }
}

struct BlockTexKeys {
    std::string upKey;
    std::string sideKey;
};

// Parse lightweight blocks.json: maps block short name -> (upKey, sideKey)
void ParseBlocksJson(const std::string& txt, std::unordered_map<std::string, BlockTexKeys>& blockToKeys) {
    size_t pos = txt.find('{');
    if (pos == std::string::npos) return;
    ++pos;
    int depth = 1;
    std::string curBlock;
    bool inTextures = false;
    int texturesDepth = 0;
    std::string subKey;

    auto readStr = [&](size_t& p) -> std::string {
        size_t e = p + 1u;
        while (e < txt.size() && txt[e] != '\"') {
            if (txt[e] == '\\' && e + 1u < txt.size()) ++e;
            ++e;
        }
        std::string s = txt.substr(p + 1u, e - p - 1u);
        p = (e < txt.size()) ? (e + 1u) : txt.size();
        return s;
    };

    while (pos < txt.size() && depth > 0) {
        const char c = txt[pos];
        if (c == '{') {
            ++depth;
            ++pos;
        } else if (c == '}') {
            if (inTextures && depth == texturesDepth) inTextures = false;
            --depth;
            ++pos;
        } else if (c == '\"') {
            std::string tok = ToLowerAscii(readStr(pos));
            while (pos < txt.size() && std::isspace(static_cast<unsigned char>(txt[pos]))) ++pos;
            const bool isKey = (pos < txt.size() && txt[pos] == ':');
            if (isKey) {
                ++pos;
                while (pos < txt.size() && std::isspace(static_cast<unsigned char>(txt[pos]))) ++pos;
                if (depth == 1) {
                    curBlock = tok;
                } else if (depth == 2 && tok == "textures" && !curBlock.empty()) {
                    if (pos < txt.size() && txt[pos] == '\"') {
                        std::string v = ToLowerAscii(readStr(pos));
                        blockToKeys[curBlock] = BlockTexKeys{ v, v };
                    } else if (pos < txt.size() && txt[pos] == '{') {
                        inTextures = true;
                        texturesDepth = depth + 1;
                    }
                } else if (inTextures && depth == texturesDepth && !curBlock.empty()) {
                    subKey = tok;
                    if (pos < txt.size() && txt[pos] == '\"') {
                        std::string v = ToLowerAscii(readStr(pos));
                        auto& entry = blockToKeys[curBlock];
                        if (subKey == "up") entry.upKey = v;
                        else if (subKey == "side" || subKey == "north") entry.sideKey = v;
                        else if (entry.upKey.empty()) entry.upKey = v;
                    }
                }
            }
        } else {
            ++pos;
        }
    }
}

struct StaticBiomeClimate {
    uint16_t    id;
    const char* name;
    float       temp;
    float       downfall;
    uint32_t    waterRgb;
    uint16_t    flags;
    uint32_t    fixedGrass;   // non-zero overrides colormap (e.g. swamp / dark_forest / badlands)
    uint32_t    fixedFoliage; // non-zero overrides colormap
};

constexpr StaticBiomeClimate kBedrockBiomes[] = {
    { 0u,   "ocean",            0.50f, 0.50f, 0x2D73D2u, BEDROCK_BIOME_FLAG_WATER, 0u, 0u },
    { 1u,   "plains",           0.80f, 0.40f, 0x3F76E4u, 0u, 0u, 0u },
    { 2u,   "desert",           2.00f, 0.00f, 0x32A598u, BEDROCK_BIOME_FLAG_ARID, 0u, 0u },
    { 3u,   "extreme_hills",    0.20f, 0.30f, 0x007BF7u, 0u, 0u, 0u },
    { 4u,   "forest",           0.70f, 0.80f, 0x3F76E4u, 0u, 0u, 0u },
    { 5u,   "taiga",            0.25f, 0.80f, 0x287082u, 0u, 0u, 0u },
    { 6u,   "swampland",        0.80f, 0.90f, 0x4C6559u, 0u, 0x6A7039u, 0x6A7039u },
    { 7u,   "river",            0.50f, 0.50f, 0x3F76E4u, BEDROCK_BIOME_FLAG_WATER, 0u, 0u },
    { 8u,   "hell",             2.00f, 0.00f, 0x905957u, BEDROCK_BIOME_FLAG_NETHER, 0x905A48u, 0x78483Cu },
    { 9u,   "the_end",          0.50f, 0.50f, 0x62529Eu, BEDROCK_BIOME_FLAG_END, 0x8EB971u, 0x71A74Du },
    { 10u,  "frozen_ocean",     0.00f, 0.50f, 0x3938C9u, BEDROCK_BIOME_FLAG_WATER | BEDROCK_BIOME_FLAG_SNOWY, 0u, 0u },
    { 11u,  "frozen_river",     0.00f, 0.50f, 0x3938C9u, BEDROCK_BIOME_FLAG_WATER | BEDROCK_BIOME_FLAG_SNOWY, 0u, 0u },
    { 12u,  "ice_plains",       0.00f, 0.50f, 0x3938C9u, BEDROCK_BIOME_FLAG_SNOWY, 0u, 0u },
    { 14u,  "mushroom_island",  0.90f, 1.00f, 0x8A8997u, 0u, 0u, 0u },
    { 16u,  "beach",            0.80f, 0.40f, 0x3F76E4u, 0u, 0u, 0u },
    { 21u,  "jungle",           0.95f, 0.90f, 0x14A2C5u, 0u, 0u, 0u },
    { 25u,  "stone_beach",      0.20f, 0.30f, 0x0D67BBu, 0u, 0u, 0u },
    { 26u,  "cold_beach",       0.05f, 0.30f, 0x3D57D6u, BEDROCK_BIOME_FLAG_SNOWY, 0u, 0u },
    { 27u,  "birch_forest",     0.60f, 0.60f, 0x3F76E4u, 0u, 0u, 0u },
    { 29u,  "roofed_forest",    0.70f, 0.80f, 0x3B6CD1u, 0u, 0x507A32u, 0u },
    { 30u,  "cold_taiga",       -0.50f, 0.40f, 0x3D57D6u, BEDROCK_BIOME_FLAG_SNOWY, 0u, 0u },
    { 32u,  "mega_taiga",       0.30f, 0.80f, 0x2D6D77u, 0u, 0u, 0u },
    { 35u,  "savanna",          1.20f, 0.00f, 0x2C8B9Cu, BEDROCK_BIOME_FLAG_ARID, 0u, 0u },
    { 37u,  "mesa",             2.00f, 0.00f, 0x4E7F81u, BEDROCK_BIOME_FLAG_ARID, 0x90814Du, 0x9E814Du },
    { 44u,  "warm_ocean",       0.50f, 0.50f, 0x43D5EEu, BEDROCK_BIOME_FLAG_WATER, 0u, 0u },
    { 45u,  "lukewarm_ocean",   0.50f, 0.50f, 0x45ADF2u, BEDROCK_BIOME_FLAG_WATER, 0u, 0u },
    { 46u,  "cold_ocean",       0.50f, 0.50f, 0x3D57D6u, BEDROCK_BIOME_FLAG_WATER, 0u, 0u },
    { 178u, "crimson_forest",   2.00f, 0.00f, 0x905957u, BEDROCK_BIOME_FLAG_NETHER, 0x942024u, 0x7A1216u },
    { 179u, "warped_forest",    2.00f, 0.00f, 0x905957u, BEDROCK_BIOME_FLAG_NETHER, 0x167E86u, 0x149082u },
    { 180u, "soulsand_valley",  2.00f, 0.00f, 0x905957u, BEDROCK_BIOME_FLAG_NETHER, 0x523E32u, 0x49372Du },
    { 181u, "basalt_deltas",    2.00f, 0.00f, 0x905957u, BEDROCK_BIOME_FLAG_NETHER, 0x4E4F54u, 0x424348u },
    { 182u, "meadow",           0.50f, 0.80f, 0x0E4ECFu, 0u, 0x83BB6Du, 0x63A948u },
    { 183u, "grove",            -0.20f, 0.80f, 0x3938C9u, BEDROCK_BIOME_FLAG_SNOWY, 0u, 0u },
    { 184u, "snowy_slopes",     -0.30f, 0.90f, 0x3938C9u, BEDROCK_BIOME_FLAG_SNOWY, 0u, 0u },
    { 185u, "jagged_peaks",     -0.70f, 0.90f, 0x3938C9u, BEDROCK_BIOME_FLAG_SNOWY, 0u, 0u },
    { 186u, "frozen_peaks",     -0.70f, 0.90f, 0x3938C9u, BEDROCK_BIOME_FLAG_SNOWY, 0u, 0u },
    { 187u, "stony_peaks",      1.00f, 0.30f, 0x3F76E4u, 0u, 0u, 0u },
    { 191u, "mangrove_swamp",   0.80f, 0.90f, 0x3A7A6Au, 0u, 0x6A7039u, 0x8DB127u },
    { 192u, "cherry_grove",     0.50f, 0.80f, 0x5DB7EFu, 0u, 0xB6DB61u, 0xB6DB61u },
    { 193u, "pale_garden",      0.70f, 0.80f, 0x76889Du, 0u, 0x778272u, 0x878D76u },
};

} // namespace

BlockVisualRegistry& BlockVisualRegistry::Instance() noexcept {
    static BlockVisualRegistry* s = new BlockVisualRegistry();
    return *s;
}

void BlockVisualRegistry::InitializeAsync(LogFn logFn) noexcept {
    mLogFn = logFn;
    if (mInitStarted.exchange(true, std::memory_order_acq_rel)) return;
    std::thread([this]() {
        ::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
        RebuildSync({});
    }).detach();
}

void BlockVisualRegistry::NotifyActiveWorldPath(const wchar_t* worldDirPath) noexcept {
    if (worldDirPath == nullptr || worldDirPath[0] == L'\0') return;
    std::wstring next(worldDirPath);
    {
        std::lock_guard<std::mutex> lk(mSnapMutex);
        if (mLastWorldDir == next) return;
        mLastWorldDir = next;
    }
    std::thread([this, p = std::filesystem::path(std::move(next))]() {
        ::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
        RebuildSync(p);
    }).detach();
}

std::shared_ptr<const RegistrySnapshot> BlockVisualRegistry::GetSnapshot() const noexcept {
    std::lock_guard<std::mutex> lk(mSnapMutex);
    return mSnapshot;
}

void BlockVisualRegistry::RebuildSync(const std::filesystem::path& worldDir) noexcept {
    const ULONGLONG t0 = ::GetTickCount64();
    std::error_code ec;

    // 1. Collect vanilla packs (lowest -> highest version)
    std::vector<std::filesystem::path> packDirs;
    const auto vanillaRoot = FindVanillaPacksDir();
    if (!vanillaRoot.empty()) {
        for (const auto& ent : std::filesystem::directory_iterator(vanillaRoot, ec)) {
            if (!ent.is_directory(ec)) continue;
            const std::string fn = ent.path().filename().string();
            if (fn.rfind("vanilla", 0) == 0 || fn.rfind("experimental", 0) == 0) {
                packDirs.push_back(ent.path());
            }
        }
        auto parseVer = [](const std::filesystem::path& p) {
            std::vector<int> segs;
            const std::string s = p.filename().string();
            segs.push_back(s.rfind("experimental", 0) == 0 ? 1 : 0);
            for (size_t i = 0u; i < s.size(); ) {
                if (s[i] >= '0' && s[i] <= '9') {
                    int v = 0;
                    while (i < s.size() && s[i] >= '0' && s[i] <= '9') { v = v * 10 + (s[i] - '0'); ++i; }
                    segs.push_back(v);
                } else ++i;
            }
            return std::pair<std::vector<int>, std::string>{ std::move(segs), s };
        };
        std::sort(packDirs.begin(), packDirs.end(), [&](const auto& a, const auto& b) { return parseVer(a) < parseVer(b); });
    }

    // 2. Discover user global + world resource packs by manifest UUID (including development packs & packcache!)
    std::unordered_map<std::string, std::filesystem::path> uuidToDir;
    const auto usersRoot = FindComMojangUsersDir();
    std::vector<std::string> activeGlobalUuids;
    if (!usersRoot.empty()) {
        const auto sharedRoot = usersRoot / L"Shared" / L"games" / L"com.mojang";
        IndexPackDirectoryByUuid(sharedRoot / L"packcache", uuidToDir, 3);
        IndexPackDirectoryByUuid(sharedRoot / L"resource_packs", uuidToDir, 2);
        IndexPackDirectoryByUuid(sharedRoot / L"development_resource_packs", uuidToDir, 2);
        for (const auto& uEnt : std::filesystem::directory_iterator(usersRoot, ec)) {
            if (!uEnt.is_directory(ec)) continue;
            const auto cm = uEnt.path() / L"games" / L"com.mojang";
            IndexPackDirectoryByUuid(cm / L"packcache", uuidToDir, 3);
            IndexPackDirectoryByUuid(cm / L"resource_packs", uuidToDir, 2);
            IndexPackDirectoryByUuid(cm / L"development_resource_packs", uuidToDir, 2);
            const auto gp = cm / L"minecraftpe" / L"global_resource_packs.json";
            if (std::filesystem::is_regular_file(gp, ec)) {
                auto uList = ParsePackOrderUuids(gp);
                for (auto& u : uList) {
                    if (std::find(activeGlobalUuids.begin(), activeGlobalUuids.end(), u) == activeGlobalUuids.end()) {
                        activeGlobalUuids.push_back(std::move(u));
                    }
                }
            }
        }
    }
    uint32_t userPacksApplied = 0u;
    for (const auto& uuid : activeGlobalUuids) {
        if (auto it = uuidToDir.find(uuid); it != uuidToDir.end()) {
            packDirs.push_back(it->second);
            ++userPacksApplied;
        }
    }
    if (!worldDir.empty() && std::filesystem::is_directory(worldDir, ec)) {
        IndexPackDirectoryByUuid(worldDir / L"resource_packs", uuidToDir, 2);
        const auto worldPackUuids = ParsePackOrderUuids(worldDir / L"world_resource_packs.json");
        for (const auto& uuid : worldPackUuids) {
            if (auto it = uuidToDir.find(uuid); it != uuidToDir.end()) {
                packDirs.push_back(it->second);
                ++userPacksApplied;
            }
        }
    }

    // 3. Layer raw block textures, colormaps, blocks.json, and terrain_texture.json across pack stack
    struct RawImgBytes {
        std::vector<uint8_t> bytes;
        bool                 isTga = false;
    };
    auto isIgnoredStem = [](std::string_view s) noexcept {
        return s.ends_with("_mer") || s.ends_with("_mers") || s.ends_with("_normal") ||
               s.ends_with("_heightmap") || s.ends_with("_carried") || s.ends_with("_colormap");
    };

    std::unordered_map<std::string, RawImgBytes> stemToRaw;
    RawImgBytes grassColormapRaw{};
    RawImgBytes foliageColormapRaw{};
    std::unordered_map<std::string, std::string>  texKeyToStem;
    std::unordered_map<std::string, BlockTexKeys> blockToTexKeys;

    auto ingestBrarchive = [&](const std::filesystem::path& brPath, bool isColormap) {
        std::vector<uint8_t> ar;
        if (!ReadFileBytes(brPath, ar) || ar.size() < 16u) return;
        uint32_t entryCount = 0u, version = 0u;
        std::memcpy(&entryCount, ar.data() + 8u, 4u);
        std::memcpy(&version, ar.data() + 12u, 4u);
        const uint64_t dataBase = 16ull + static_cast<uint64_t>(entryCount) * 256ull;
        if (version != 1u || entryCount == 0u || entryCount > 32768u || dataBase > ar.size()) return;
        for (uint32_t ei = 0u; ei < entryCount; ++ei) {
            const uint8_t* ent = ar.data() + 16u + static_cast<size_t>(ei) * 256u;
            const uint8_t nameLen = ent[0];
            if (nameLen < 5u || nameLen > 240u) continue;
            std::string fname = ToLowerAscii(std::string_view(reinterpret_cast<const char*>(ent + 1u), nameLen));
            const bool isPng = fname.ends_with(".png");
            const bool isTga = !isPng && fname.ends_with(".tga");
            if (!isPng && !isTga) continue;
            uint32_t relOff = 0u, sz = 0u;
            std::memcpy(&relOff, ent + 248u, 4u);
            std::memcpy(&sz, ent + 252u, 4u);
            const uint64_t absOff = dataBase + relOff;
            if (sz < 8u || absOff + sz > ar.size()) continue;
            std::string stem = fname.substr(0u, fname.size() - 4u);
            if (const size_t sl = stem.find_last_of("/\\"); sl != std::string::npos) stem.erase(0u, sl + 1u);
            if (isColormap) {
                if (stem == "grass")   { grassColormapRaw.bytes.assign(ar.data() + absOff, ar.data() + absOff + sz); grassColormapRaw.isTga = isTga; }
                if (stem == "foliage") { foliageColormapRaw.bytes.assign(ar.data() + absOff, ar.data() + absOff + sz); foliageColormapRaw.isTga = isTga; }
                continue;
            }
            if (isIgnoredStem(stem)) continue;
            auto& dst = stemToRaw[stem];
            dst.bytes.assign(ar.data() + absOff, ar.data() + absOff + sz);
            dst.isTga = isTga;
        }
    };

    for (const auto& pack : packDirs) {
        if (const auto bj = pack / L"blocks.json"; std::filesystem::is_regular_file(bj, ec)) {
            ParseBlocksJson(ReadTextFile(bj), blockToTexKeys);
        }
        if (const auto tj = pack / L"textures" / L"terrain_texture.json"; std::filesystem::is_regular_file(tj, ec)) {
            ParseTerrainTextureJson(ReadTextFile(tj), texKeyToStem);
        }
        if (const auto br = pack / L"__brarchive" / L"textures" / L"blocks.brarchive"; std::filesystem::is_regular_file(br, ec)) {
            ingestBrarchive(br, false);
        }
        if (const auto brCm = pack / L"__brarchive" / L"textures" / L"colormap.brarchive"; std::filesystem::is_regular_file(brCm, ec)) {
            ingestBrarchive(brCm, true);
        }
        if (const auto brDir = pack / L"__brarchive" / L"textures" / L"blocks"; std::filesystem::is_directory(brDir, ec)) {
            for (const auto& f : std::filesystem::recursive_directory_iterator(brDir, ec)) {
                if (f.is_regular_file(ec) && f.path().extension() == L".brarchive") ingestBrarchive(f.path(), false);
            }
        }
        if (const auto blkDir = pack / L"textures" / L"blocks"; std::filesystem::is_directory(blkDir, ec)) {
            for (const auto& f : std::filesystem::recursive_directory_iterator(blkDir, ec)) {
                if (!f.is_regular_file(ec)) continue;
                const auto ext = ToLowerAscii(f.path().extension().string());
                const bool isPng = (ext == ".png");
                const bool isTga = (ext == ".tga");
                if (!isPng && !isTga) continue;
                const std::string stem = ToLowerAscii(f.path().stem().string());
                if (isIgnoredStem(stem)) continue;
                std::vector<uint8_t> bytes;
                if (ReadFileBytes(f.path(), bytes)) {
                    stemToRaw[stem] = RawImgBytes{ std::move(bytes), isTga };
                }
            }
        }
        if (const auto cmDir = pack / L"textures" / L"colormap"; std::filesystem::is_directory(cmDir, ec)) {
            for (const char* name : { "grass.png", "grass.tga", "foliage.png", "foliage.tga" }) {
                const auto p = cmDir / name;
                if (!std::filesystem::is_regular_file(p, ec)) continue;
                std::vector<uint8_t> bytes;
                if (!ReadFileBytes(p, bytes)) continue;
                const bool isTga = std::string_view(name).ends_with(".tga");
                if (name[0] == 'g') grassColormapRaw   = RawImgBytes{ std::move(bytes), isTga };
                else                foliageColormapRaw = RawImgBytes{ std::move(bytes), isTga };
            }
        }
    }

    // 4. Decode all textures via WIC + TGA once into immutable RegistrySnapshot
    const HRESULT hrCom = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool didInitCom = SUCCEEDED(hrCom);
    Microsoft::WRL::ComPtr<IWICImagingFactory> factory;
    if (FAILED(::CoCreateInstance(CLSID_WICImagingFactory2, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory)))) {
        ::CoCreateInstance(CLSID_WICImagingFactory1, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory));
    }

    auto snap = std::make_shared<RegistrySnapshot>();
    snap->packCount     = static_cast<uint32_t>(packDirs.size());
    snap->userPackCount = userPacksApplied;
    snap->packedCutoutMasks.assign(kWordsPerMask, 0xFFFFFFFFu); // mask 0 = all-ones dummy
    snap->cutoutMaskCount = 1u;

    auto decodeRaw = [&](const RawImgBytes& raw, DecodedImage& dst) noexcept -> bool {
        if (raw.bytes.empty()) return false;
        return raw.isTga
            ? DecodeTgaRgba(raw.bytes.data(), static_cast<uint32_t>(raw.bytes.size()), dst)
            : DecodePngRgba(factory.Get(), raw.bytes.data(), static_cast<uint32_t>(raw.bytes.size()), dst);
    };

    DecodedImage grassCm{}, foliageCm{};
    snap->hasGrassColormap   = decodeRaw(grassColormapRaw, grassCm);
    snap->hasFoliageColormap = decodeRaw(foliageColormapRaw, foliageCm);

    std::unordered_map<std::string, uint32_t> stemToRgb;
    stemToRgb.reserve(stemToRaw.size());

    for (const auto& [stem, raw] : stemToRaw) {
        DecodedImage img{};
        if (!decodeRaw(raw, img)) continue;
        const TexSummary sum = AnalyzeTextureRgba(img);
        if (!sum.valid) continue;
        stemToRgb[stem] = sum.avgRgb24;
        if (sum.hasTransparency && snap->cutoutMaskCount < kMaxCutoutMasks) {
            const uint32_t id = snap->cutoutMaskCount++;
            snap->cutoutMaskByStem[stem] = id;
            snap->packedCutoutMasks.insert(snap->packedCutoutMasks.end(), sum.cutoutWords, sum.cutoutWords + kWordsPerMask);
        }
    }

    if (didInitCom) ::CoUninitialize();

    // 5. Build biome visual table backed by active pack grass.png & foliage.png colormaps
    //    (with analytical Mojang (temp, downfall) triangle fallback so missing colormaps NEVER flatten all biomes to Plains green!)
    auto evalAnalyticalBiomeRgb = [](float temp, float downfall, bool isFoliage) noexcept -> uint32_t {
        const float t = std::clamp(temp, 0.0f, 1.0f);
        const float d = std::clamp(downfall, 0.0f, 1.0f) * t;
        // Barycentric triangle: cold-dry (t=0,d=0), hot-dry (t=1,d=0), hot-wet (t=1,d=1)
        const float wCold = 1.0f - t;
        const float wDry  = t - d;
        const float wWet  = d;
        const float r = isFoliage ? (96.0f * wCold + 174.0f * wDry + 48.0f * wWet) : (128.0f * wCold + 191.0f * wDry + 89.0f * wWet);
        const float g = isFoliage ? (161.0f * wCold + 164.0f * wDry + 187.0f * wWet) : (180.0f * wCold + 183.0f * wDry + 201.0f * wWet);
        const float b = isFoliage ? (123.0f * wCold + 42.0f * wDry + 11.0f * wWet) : (151.0f * wCold + 85.0f * wDry + 60.0f * wWet);
        return (static_cast<uint32_t>(std::clamp(static_cast<int>(std::lround(r)), 0, 255)) << 16u) |
               (static_cast<uint32_t>(std::clamp(static_cast<int>(std::lround(g)), 0, 255)) << 8u) |
                static_cast<uint32_t>(std::clamp(static_cast<int>(std::lround(b)), 0, 255));
    };
    for (const auto& b : kBedrockBiomes) {
        BedrockHostBiomeVisualV2 bv{};
        bv.biomeId      = b.id;
        bv.flags        = b.flags;
        bv.waterRgb24   = b.waterRgb;
        bv.grassRgb24   = (b.fixedGrass != 0u) ? b.fixedGrass
                          : (snap->hasGrassColormap ? SampleColormapRgb(grassCm, b.temp, b.downfall) : evalAnalyticalBiomeRgb(b.temp, b.downfall, false));
        bv.foliageRgb24 = (b.fixedFoliage != 0u) ? b.fixedFoliage
                          : (snap->hasFoliageColormap ? SampleColormapRgb(foliageCm, b.temp, b.downfall) : evalAnalyticalBiomeRgb(b.temp, b.downfall, true));
        std::snprintf(bv.name, sizeof(bv.name), "%s", b.name);
        snap->biomeById[b.id] = bv;
    }

    // 6. Resolve block short names -> BedrockHostBlockVisualV2 (topRgb24 + sideRgb24 + cutoutMaskId + tintMode)
    auto resolveStemRgb = [&](const std::string& keyOrStem, uint32_t& outRgb, uint32_t& outMask) -> bool {
        if (auto it = stemToRgb.find(keyOrStem); it != stemToRgb.end()) {
            outRgb = it->second;
            if (auto m = snap->cutoutMaskByStem.find(keyOrStem); m != snap->cutoutMaskByStem.end()) outMask = m->second;
            return true;
        }
        if (auto it = texKeyToStem.find(keyOrStem); it != texKeyToStem.end()) {
            if (auto it2 = stemToRgb.find(it->second); it2 != stemToRgb.end()) {
                outRgb = it2->second;
                if (auto m = snap->cutoutMaskByStem.find(it->second); m != snap->cutoutMaskByStem.end()) outMask = m->second;
                return true;
            }
        }
        return false;
    };

    auto isPreColoredTexture = [](uint32_t rgb24) noexcept -> bool {
        const int r = static_cast<int>((rgb24 >> 16u) & 0xFFu);
        const int g = static_cast<int>((rgb24 >> 8u)  & 0xFFu);
        const int b = static_cast<int>( rgb24         & 0xFFu);
        const int hi = std::max(r, std::max(g, b));
        const int lo = std::min(r, std::min(g, b));
        return (hi - lo) > 28; // Saturated pack texture (e.g. Autumn Forest crimson/amber/gold leaves) -> preserve exact RGB!
    };

    auto inferTintAndFlags = [&](std::string_view name, uint32_t topRgb24, uint8_t& outTint, uint8_t& outFlags, uint8_t& outLight) noexcept {
        outTint  = 0u;
        outFlags = BEDROCK_SPAN_FLAG_SOLID;
        outLight = 0u;
        if (name == "grass" || name == "grass_block") {
            outTint = isPreColoredTexture(topRgb24) ? 0u : 1u;
            outFlags = static_cast<uint8_t>(BEDROCK_SPAN_FLAG_SOLID | BEDROCK_SPAN_FLAG_GRASS_SIDE);
        } else if (name.find("leaves") != std::string_view::npos) {
            outFlags = static_cast<uint8_t>(BEDROCK_SPAN_FLAG_SOLID | BEDROCK_SPAN_FLAG_FOLIAGE);
            if (name.find("cherry") != std::string_view::npos || name.find("pale_oak") != std::string_view::npos ||
                name.find("azalea") != std::string_view::npos || isPreColoredTexture(topRgb24)) {
                outTint = 0u;
            } else if (name.find("spruce") != std::string_view::npos) {
                outTint = 4u;
            } else if (name.find("birch") != std::string_view::npos) {
                outTint = 5u;
            } else {
                outTint = 2u;
            }
        } else if (name == "water" || name == "flowing_water") {
            outTint = 3u; outFlags = BEDROCK_SPAN_FLAG_WATER;
        } else if (name == "lava" || name == "flowing_lava") {
            outFlags = static_cast<uint8_t>(BEDROCK_SPAN_FLAG_SOLID | BEDROCK_SPAN_FLAG_EMISSIVE | BEDROCK_SPAN_FLAG_LAVA);
            outLight = 15u;
        } else if (name == "glowstone" || name == "shroomlight" || name == "magma" || name == "ochre_froglight" ||
                   name == "verdant_froglight" || name == "lit_pumpkin" || name == "jack_o_lantern") {
            outFlags = static_cast<uint8_t>(BEDROCK_SPAN_FLAG_SOLID | BEDROCK_SPAN_FLAG_EMISSIVE);
            outLight = 15u;
        } else if (name == "sea_lantern" || name == "beacon" || name == "pearlescent_froglight" || name == "crying_obsidian") {
            outFlags = static_cast<uint8_t>(BEDROCK_SPAN_FLAG_SOLID | BEDROCK_SPAN_FLAG_EMISSIVE | BEDROCK_SPAN_FLAG_COOL_LIGHT);
            outLight = 15u;
        }
    };

    // Populate directly from stemToRgb first (handles modern 1.20+ block names matching texture stems)
    for (const auto& [stem, rgb] : stemToRgb) {
        BedrockHostBlockVisualV2 vis{};
        vis.topRgb24  = rgb;
        vis.sideRgb24 = rgb;
        if (auto m = snap->cutoutMaskByStem.find(stem); m != snap->cutoutMaskByStem.end()) vis.cutoutMaskId = m->second;
        inferTintAndFlags(stem, vis.topRgb24, vis.tintMode, vis.flags, vis.blockLight4);
        vis.valid = 1u;
        snap->blockByShortName[stem] = vis;
    }
    // Layer blocks.json explicit up/side mappings on top (handles grass_top/grass_side, logs, nylium, etc.)
    for (const auto& [blkName, keys] : blockToTexKeys) {
        uint32_t topRgb = 0u, sideRgb = 0u, topMask = 0u, sideMask = 0u;
        const bool okTop  = !keys.upKey.empty()   && resolveStemRgb(keys.upKey, topRgb, topMask);
        const bool okSide = !keys.sideKey.empty() && resolveStemRgb(keys.sideKey, sideRgb, sideMask);
        if (!okTop && !okSide) continue;
        BedrockHostBlockVisualV2 vis{};
        vis.topRgb24     = okTop ? topRgb : sideRgb;
        vis.sideRgb24    = okSide ? sideRgb : topRgb;
        vis.cutoutMaskId = topMask ? topMask : sideMask;
        inferTintAndFlags(blkName, vis.topRgb24, vis.tintMode, vis.flags, vis.blockLight4);
        vis.valid = 1u;
        snap->blockByShortName[blkName] = vis;
    }
    // Common Bedrock alias parity (grass <-> grass_block, oak_leaves <-> leaves_oak, etc.)
    auto copyAlias = [&](const char* dst, const char* src) {
        if (auto it = snap->blockByShortName.find(src); it != snap->blockByShortName.end()) {
            if (snap->blockByShortName.find(dst) == snap->blockByShortName.end()) {
                snap->blockByShortName[dst] = it->second;
            }
        }
    };
    copyAlias("grass_block", "grass");
    copyAlias("grass", "grass_block");
    copyAlias("oak_leaves", "leaves_oak");
    copyAlias("spruce_leaves", "leaves_spruce");
    copyAlias("birch_leaves", "leaves_birch");
    copyAlias("jungle_leaves", "leaves_jungle");
    copyAlias("acacia_leaves", "leaves_acacia");
    copyAlias("dark_oak_leaves", "leaves_big_oak");
    copyAlias("crimson_nylium", "crimson_nylium_top");
    copyAlias("warped_nylium", "warped_nylium_top");
    copyAlias("end_stone", "end_stone");

    const uint32_t nextEpoch = mEpoch.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    snap->epoch = nextEpoch;
    {
        std::lock_guard<std::mutex> lk(mSnapMutex);
        mSnapshot = snap;
    }

    if (mLogFn != nullptr) {
        char buf[384]{};
        std::snprintf(
            buf, sizeof(buf),
            "[BlockVisualRegistry] epoch=%u packs=%u (user=%u) blocks=%zu biomes=%zu cutouts=%u colormaps(grass=%d,fol=%d) in %llu ms",
            nextEpoch, snap->packCount, snap->userPackCount,
            snap->blockByShortName.size(), snap->biomeById.size(),
            snap->cutoutMaskCount > 0u ? (snap->cutoutMaskCount - 1u) : 0u,
            snap->hasGrassColormap ? 1 : 0, snap->hasFoliageColormap ? 1 : 0,
            static_cast<unsigned long long>(::GetTickCount64() - t0)
        );
        mLogFn("INFO", buf);
    }
}

bool BlockVisualRegistry::QueryBlockVisualByName(std::string_view fullName, BedrockHostBlockVisualV2& outVis) const noexcept {
    outVis = {};
    const auto snap = GetSnapshot();
    if (!snap) return false;
    const std::string key = ToLowerAscii(StripMinecraftPrefix(fullName));
    if (auto it = snap->blockByShortName.find(key); it != snap->blockByShortName.end()) {
        outVis = it->second;
        return true;
    }
    return false;
}

bool BlockVisualRegistry::QueryBiomeVisualById(uint16_t biomeId, BedrockHostBiomeVisualV2& outVis) const noexcept {
    outVis = {};
    const auto snap = GetSnapshot();
    if (!snap) return false;
    if (auto it = snap->biomeById.find(biomeId); it != snap->biomeById.end()) {
        outVis = it->second;
        return true;
    }
    return false;
}

bool BlockVisualRegistry::GetCutoutMaskBuffer(const uint32_t** outWords, uint32_t* outWordCount, uint32_t* outMaskCount) const noexcept {
    std::shared_ptr<const RegistrySnapshot> snap;
    {
        std::lock_guard<std::mutex> lk(mSnapMutex);
        snap = mSnapshot;
        if (!snap || snap->packedCutoutMasks.empty()) return false;
        // Pin the handed-out snapshot so raw C-ABI pointers never dangle if a pack reload replaces mSnapshot!
        bool alreadyPinned = false;
        for (const auto& p : mPinnedCutoutSnapshots) {
            if (p.get() == snap.get()) { alreadyPinned = true; break; }
        }
        if (!alreadyPinned) {
            mPinnedCutoutSnapshots.push_back(snap);
        }
    }
    if (outWords)     *outWords     = snap->packedCutoutMasks.data();
    if (outWordCount) *outWordCount = static_cast<uint32_t>(snap->packedCutoutMasks.size());
    if (outMaskCount) *outMaskCount = snap->cutoutMaskCount;
    return true;
}

uint32_t BlockVisualRegistry::LookupCutoutMaskId(std::string_view shortName) const noexcept {
    const auto snap = GetSnapshot();
    if (!snap || shortName.empty()) return 0u;
    std::string key = ToLowerAscii(StripMinecraftPrefix(shortName));
    if (key.rfind("waxed_", 0) == 0) key.erase(0u, 6u);
    auto findM = [&](const std::string& k) noexcept -> uint32_t {
        if (auto it = snap->cutoutMaskByStem.find(k); it != snap->cutoutMaskByStem.end()) return it->second;
        return 0u;
    };
    if (uint32_t id = findM(key)) return id;

    static const std::pair<const char*, const char*> kAliases[] = {
        { "oak_door_top",       "door_wood_upper" },
        { "oak_door_bottom",    "door_wood_lower" },
        { "wooden_door_top",    "door_wood_upper" },
        { "wooden_door_bottom", "door_wood_lower" },
        { "oak_trapdoor",       "trapdoor" },
        { "short_grass",        "tallgrass" },
        { "poppy",              "flower_rose" },
        { "dandelion",          "flower_dandelion" },
        { "blue_orchid",        "flower_blue_orchid" },
        { "allium",             "flower_allium" },
        { "azure_bluet",        "flower_houstonia" },
        { "oxeye_daisy",        "flower_oxeye_daisy" },
        { "cornflower",         "flower_cornflower" },
        { "lily_of_the_valley", "flower_lily_of_the_valley" },
        { "oak_leaves",         "leaves_oak" },
        { "spruce_leaves",      "leaves_spruce" },
        { "birch_leaves",       "leaves_birch" },
        { "jungle_leaves",      "leaves_jungle" },
        { "acacia_leaves",      "leaves_acacia" },
        { "dark_oak_leaves",    "leaves_big_oak" },
    };
    for (const auto& [a, b] : kAliases) {
        if (key == a) {
            if (uint32_t id = findM(b)) return id;
        }
    }
    return 0u;
}

uint32_t BlockVisualRegistry::ResolveBlockTopRgb(std::string_view shortName, uint32_t fallbackRgb) const noexcept {
    BedrockHostBlockVisualV2 vis{};
    if (QueryBlockVisualByName(shortName, vis) && vis.valid != 0u) return vis.topRgb24;
    return fallbackRgb;
}

uint32_t BlockVisualRegistry::ResolveBlockSideRgb(std::string_view shortName, uint32_t fallbackRgb) const noexcept {
    BedrockHostBlockVisualV2 vis{};
    if (QueryBlockVisualByName(shortName, vis) && vis.valid != 0u) return vis.sideRgb24;
    return fallbackRgb;
}

} // namespace bedrockinjector::host
