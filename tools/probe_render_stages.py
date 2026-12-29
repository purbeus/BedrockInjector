#!/usr/bin/env python3
"""
Phase 3 Offline PE Disassembly & RTTI Probe for retail Minecraft Bedrock 1.26.7101.0.
Reads PE headers, .pdata RUNTIME_FUNCTION bounds, .rdata RTTI/strings, and runs dumpbin /DISASM
around LevelRendererCamera::$render, $preRenderUpdate, and RenderChunkBuilder::build_ao.
Writes full proof to BedrockInjector/docs/audits/render_stage_probe_audit.txt.
"""
import re
import struct
import subprocess
import sys
from pathlib import Path

PROJECTS_ROOT = Path(__file__).resolve().parent.parent.parent
OUT_AUDIT = PROJECTS_ROOT / "BedrockInjector" / "docs" / "audits" / "render_stage_probe_audit.txt"

TARGET_RVAS = {
    "LevelRendererCamera::$render": 0x5D25120,
    "LevelRendererCamera::$preRenderUpdate": 0x5D23BE0,
    "RenderChunkBuilder::build_ao": 0x77E0830,
    "RenderStage::render": 0x221E860,
}


def find_minecraft_exe() -> Path:
    ps = subprocess.check_output(
        ["powershell", "-NoProfile", "-Command",
         "(Get-AppxPackage -Name 'Microsoft.MinecraftUWP' | Select-Object -First 1).InstallLocation"],
        text=True,
    ).strip()
    exe = Path(ps) / "Minecraft.Windows.exe"
    if not exe.is_file():
        raise SystemExit(f"[ERROR] Minecraft.Windows.exe not found at {exe}")
    return exe


def find_dumpbin() -> Path:
    for root in (
        Path(r"C:\Program Files (x86)\Microsoft Visual Studio"),
        Path(r"C:\Program Files\Microsoft Visual Studio"),
    ):
        if not root.is_dir():
            continue
        matches = sorted(root.glob(r"*\*\VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe"), reverse=True)
        if matches:
            return matches[0]
    raise SystemExit("[ERROR] dumpbin.exe not found.")


def parse_pe(exe: Path):
    with exe.open("rb") as f:
        dos = f.read(64)
        e_lfanew = struct.unpack_from("<I", dos, 60)[0]
        f.seek(e_lfanew)
        pe_sig = f.read(4)
        assert pe_sig == b"PE\x00\x00"
        coff = f.read(20)
        _mach, num_sec, ts, _ptr, _nsym, opt_sz, _ch = struct.unpack("<HHIIIHH", coff)
        opt = f.read(opt_sz)
        magic = struct.unpack_from("<H", opt, 0)[0]
        assert magic == 0x20B  # PE32+
        image_base = struct.unpack_from("<Q", opt, 24)[0]
        size_of_image = struct.unpack_from("<I", opt, 56)[0]
        sections = []
        for _ in range(num_sec):
            sh = f.read(40)
            name = sh[:8].rstrip(b"\x00").decode("ascii", "replace")
            vsz, va, rsz, rptr = struct.unpack_from("<IIII", sh, 8)
            sections.append({"name": name, "va": va, "vsz": vsz, "rptr": rptr, "rsz": rsz})
    return {"timestamp": ts, "size_of_image": size_of_image, "image_base": image_base, "sections": sections}


def lookup_pdata_range(exe: Path, pe_info: dict, target_rva: int) -> tuple[int, int] | None:
    pdata = next((s for s in pe_info["sections"] if s["name"] == ".pdata"), None)
    if not pdata:
        return None
    with exe.open("rb") as f:
        f.seek(pdata["rptr"])
        raw = f.read(pdata["rsz"])
    n = len(raw) // 12
    lo, hi = 0, n - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        b, e, _u = struct.unpack_from("<III", raw, mid * 12)
        if target_rva < b:
            hi = mid - 1
        elif target_rva >= e:
            lo = mid + 1
        else:
            return (b, e)
    return None


def scan_rdata_stage_strings(exe: Path, pe_info: dict) -> list[tuple[int, str]]:
    rdata = next((s for s in pe_info["sections"] if s["name"] == ".rdata"), None)
    if not rdata:
        return []
    with exe.open("rb") as f:
        f.seek(rdata["rptr"])
        raw = f.read(rdata["rsz"])
    hits = []
    # Match RTTI class names & render stage identifiers
    rx = re.compile(
        rb"(?:\.\?AV[A-Za-z0-9_@]*(?:Shadow|Deferred|Water|Terrain|RenderStage|LevelRenderer|RenderChunk|Prepass|Volumetric)[A-Za-z0-9_@]*@@)"
        rb"|(?:(?:ShadowMap|DeferredShading|DeferredWater|WaterExtinction|RenderChunk|LevelRendererCamera|RenderStage)[A-Za-z0-9_:.]{2,64})"
    )
    seen = set()
    for m in rx.finditer(raw):
        s = m.group(0).decode("ascii", "replace")
        if s not in seen:
            seen.add(s)
            hits.append((rdata["va"] + m.start(), s))
            if len(hits) >= 200:
                break
    return hits


def disasm_range(dumpbin: Path, exe: Path, image_base: int, start_rva: int, end_rva: int, max_lines: int = 240) -> list[str]:
    va0 = image_base + start_rva
    va1 = image_base + min(end_rva, start_rva + 0x1200)
    cmd = [
        str(dumpbin), "/NOLOGO", "/DISASM:NOBYTES",
        f"/RANGE:0x{va0:X},0x{va1:X}",
        str(exe),
    ]
    res = subprocess.run(cmd, text=True, capture_output=True)
    lines = res.stdout.splitlines()
    if len(lines) > max_lines:
        return lines[:max_lines] + [f"... ({len(lines) - max_lines} more instructions truncated; range=0x{start_rva:X}..0x{end_rva:X})"]
    return lines


def main() -> int:
    exe = find_minecraft_exe()
    dumpbin = find_dumpbin()
    pe = parse_pe(exe)
    pe_key = f"{pe['timestamp']:08X}_{pe['size_of_image']:08X}"

    out = [
        "=== BEDROCKINJECTOR PHASE 3 OFFLINE PE RENDER-STAGE PROBE AUDIT ===",
        f"Binary:        {exe}",
        f"PE Key:        {pe_key} (expected 6B1C57C1_149EE000)",
        f"ImageBase:     0x{pe['image_base']:016X}",
        "Sections:",
    ]
    for s in pe["sections"]:
        out.append(f"  {s['name']:8s} VA=0x{s['va']:08X} VSZ=0x{s['vsz']:08X} RAW=0x{s['rptr']:08X} RSZ=0x{s['rsz']:08X}")
    out.append("")

    for name, rva in TARGET_RVAS.items():
        rng = lookup_pdata_range(exe, pe, rva)
        out.append(f"=== FUNCTION: {name} (RVA 0x{rva:X}) ===")
        if rng is None:
            out.append("  [WARN] Not found in .pdata!")
            continue
        b, e = rng
        out.append(f"  .pdata RUNTIME_FUNCTION: BeginRVA=0x{b:X} EndRVA=0x{e:X} Size=0x{e - b:X} ({e - b} bytes)")
        dlines = disasm_range(dumpbin, exe, pe["image_base"], b, e, max_lines=220)
        # Extract direct call targets for cross-referencing
        call_rvas = []
        for ln in dlines:
            m = re.search(r"\bcall\s+([0-9A-Fa-f]{12,16})\b", ln)
            if m:
                tgt = int(m.group(1), 16) - pe["image_base"]
                if 0 < tgt < pe["size_of_image"]:
                    call_rvas.append(tgt)
        if call_rvas:
            uniq = sorted(set(call_rvas))
            out.append("  Direct call RVAs in sampled body: " + ", ".join(f"0x{x:X}" for x in uniq[:32]))
        out.extend(dlines)
        out.append("")

    out.append("=== LevelRendererCamera::$render FULL .rdata STRING & CALL MAP ===")
    rdata_sec = next((s for s in pe["sections"] if s["name"] == ".rdata"), None)
    if rdata_sec:
        with exe.open("rb") as f:
            f.seek(rdata_sec["rptr"])
            rdata_raw = f.read(rdata_sec["rsz"])
        lrc_rng = lookup_pdata_range(exe, pe, 0x5D25120)
        if lrc_rng:
            res_full = subprocess.run(
                [str(dumpbin), "/NOLOGO", "/DISASM:NOBYTES",
                 f"/RANGE:0x{pe['image_base'] + lrc_rng[0]:X},0x{pe['image_base'] + lrc_rng[1]:X}",
                 str(exe)],
                text=True, capture_output=True,
            )
            full_lines = res_full.stdout.splitlines()
            out.append(f"  Total disassembled instructions: {len(full_lines)}")
            seen_s = set()
            for idx, ln in enumerate(full_lines):
                m = re.search(r"lea\s+\w+,\[(000000015[0-3][0-9A-Fa-f]{6})h\]", ln)
                if m:
                    va = int(m.group(1), 16)
                    rva = va - pe["image_base"]
                    if rdata_sec["va"] <= rva < rdata_sec["va"] + len(rdata_raw):
                        off = rva - rdata_sec["va"]
                        raw = rdata_raw[off : off + 72].split(b"\x00")[0]
                        if len(raw) >= 4 and all(32 <= b < 127 for b in raw):
                            s = raw.decode("ascii")
                            if s not in seen_s:
                                seen_s.add(s)
                                addr = ln.strip().split(":")[0]
                                # Also find next call within 12 lines
                                next_call = ""
                                for k in range(idx + 1, min(idx + 14, len(full_lines))):
                                    cm = re.search(r"\bcall\s+([0-9A-Fa-f]{12,16})\b", full_lines[k])
                                    if cm:
                                        crva = int(cm.group(1), 16) - pe["image_base"]
                                        next_call = f" -> nextCall=0x{crva:X}"
                                        break
                                out.append(f"  {addr} -> 0x{rva:08X} \"{s}\"{next_call}")
    out.append("")

    out.append("=== .rdata RENDER STAGE & RTTI SYMBOLS (SAMPLE) ===")
    for rva, sym in scan_rdata_stage_strings(exe, pe):
        out.append(f"  0x{rva:08X}  {sym}")

    OUT_AUDIT.parent.mkdir(parents=True, exist_ok=True)
    OUT_AUDIT.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"[probe_render_stages] PE={pe_key} wrote {OUT_AUDIT} ({OUT_AUDIT.stat().st_size / 1024:.1f} KB, {len(out)} lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
