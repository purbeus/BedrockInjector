#!/usr/bin/env python3
"""
Unified audit collector for BedrockInjector + VibrantPT + BedrockLOD.
Writes a comprehensive diagnostics packet to BedrockInjector/docs/audits/bedrock_audit_latest.txt.
"""
import argparse
import csv
import math
import os
import re
import subprocess
from collections import Counter
from pathlib import Path

PROJECTS_ROOT = Path(__file__).resolve().parent.parent.parent
RT_DIR   = PROJECTS_ROOT / "BedrockRuntime"
INJ_DIR  = PROJECTS_ROOT / "BedrockInjector"
BLOD_DIR = PROJECTS_ROOT / "BedrockLOD"
VPT_DIR  = PROJECTS_ROOT / "VibrantPT"

OUT_DIR  = INJ_DIR / "docs" / "audits"
OUT_PATH = OUT_DIR / "bedrock_audit_latest.txt"

lines: list[str] = []


def add(s: str = "") -> None:
    lines.append(s)


def safe_read_lines(path: Path) -> list[str] | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as e:
        add(f"(unreadable: {e})")
        return None


def dump_text_smart(path: Path, head_n: int = 80, tail_n: int = 240, include_warn_err: bool = False, preloaded: list[str] | None = None) -> None:
    add("")
    add(f"=== LOG/CFG: {path} ===")
    if not path.is_file():
        add("(missing)")
        return
    fl = preloaded if preloaded is not None else safe_read_lines(path)
    if fl is None:
        return
    add(f"total_lines={len(fl)}")
    if len(fl) <= head_n + tail_n:
        lines.extend(fl)
        return
    lines.extend(fl[:head_n])
    add(f"... (skipped {len(fl) - head_n - tail_n} middle lines) ...")
    if include_warn_err:
        mid = fl[head_n : len(fl) - tail_n]
        important = [
            f"L{idx + head_n + 1}: {ln}"
            for idx, ln in enumerate(mid)
            if any(tok in ln for tok in ("[WARN]", "[ERROR]", "CRASH", "[HostGenParity]", "SampleGrid OK", "World switched", "[HorizonShadow]", "[BLAS_STAGE_FAIL]"))
        ]
        if important:
            add(f"--- middle WARN/ERROR/KEY lines ({len(important)} total, showing up to 120) ---")
            lines.extend(important[:120])
    lines.extend(fl[-tail_n:])


def dump_hitch_digest(path: Path) -> None:
    add("")
    add(f"=== HITCH LOG FULL STATISTICAL DIGEST: {path} ===")
    if not path.is_file():
        add("(missing)")
        return
    rows = []
    hitch_events = []
    header = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for raw_line in f:
                line = raw_line.replace("\x00", "").strip()
                if not line:
                    continue
                if line.startswith("[Hitch]") or line.startswith("["):
                    hitch_events.append(line)
                    continue
                try:
                    row = next(csv.reader([line]), None)
                except csv.Error:
                    continue
                if not row:
                    continue
                if not header and ("present_ms" in row or "frame" in row[0].lower()):
                    header = [c.strip() for c in row]
                    continue
                rows.append(row)
    except OSError as e:
        add(f"(unreadable: {e})")
        return
    add(f"total_data_rows={len(rows)}  hitch_event_lines={len(hitch_events)}")
    if not rows:
        if hitch_events:
            add("--- LAST 10 [Hitch] EVENTS ---")
            for ev in hitch_events[-10:]:
                add("  " + ev)
        return

    pres_idx = 2
    culprit_idx = -1
    if header:
        for i, h in enumerate(header):
            hl = h.lower()
            if hl == "present_ms":
                pres_idx = i
            elif "culprit" in hl:
                culprit_idx = i

    parsed = []
    culprits = Counter()
    for idx, r in enumerate(rows):
        if len(r) <= pres_idx:
            continue
        try:
            pms = float(r[pres_idx])
        except ValueError:
            continue
        if not math.isfinite(pms):
            continue
        if culprit_idx >= 0 and culprit_idx < len(r):
            culp = r[culprit_idx].strip()
            if culp and not culp.startswith("["):
                culprits[culp] += 1
        parsed.append((pms, idx + 1, r))

    if not parsed:
        add("(no numeric present_ms rows)")
        return

    vals = sorted(x[0] for x in parsed)
    n = len(vals)

    def pct(p: float) -> float:
        pos = min(n - 1, max(0, int(math.ceil(p * n)) - 1))
        return vals[pos]

    over_50 = sum(1 for v in vals if v >= 50.0)
    over_100 = sum(1 for v in vals if v >= 100.0)
    over_500 = sum(1 for v in vals if v >= 500.0)
    add(
        f"present_ms: p50={pct(0.50):.2f}  p95={pct(0.95):.2f}  p99={pct(0.99):.2f}  "
        f"max={vals[-1]:.2f}  >=50ms:{over_50}  >=100ms:{over_100}  >=500ms:{over_500}"
    )
    if culprits:
        add("culprit_counts: " + ", ".join(f"{k}={v}" for k, v in culprits.most_common(12)))

    add("--- TOP 25 SLOWEST FRAMES ACROSS ENTIRE SESSION ---")
    if header:
        add("  row | " + ",".join(header))
    for pms, row_no, r in sorted(parsed, key=lambda x: x[0], reverse=True)[:25]:
        add(f"  #{row_no:05d} ({pms:7.2f} ms) | " + ",".join(r))

    add("--- LAST 15 ROWS ---")
    for r in rows[-15:]:
        add("  " + ",".join(r))

    if hitch_events:
        add(f"--- LAST 10 [Hitch] EVENT LINES (of {len(hitch_events)}) ---")
        for ev in hitch_events[-10:]:
            add("  " + ev)


def dump_calibration_summary(path: Path) -> None:
    add("")
    add(f"=== CALIBRATION LOG SUMMARY + TAIL: {path} ===")
    if not path.is_file():
        add("(missing)")
        return
    fl = safe_read_lines(path)
    if fl is None:
        return
    add(f"total_lines={len(fl)}")
    keys = ("[BLAS_STAGE_FAIL]", "[RD_FRONTEND]", "[RESIZE_DIAG]", "[WORLD_RESET]", "vram_mb=")
    counts = {k: sum(1 for ln in fl if k in ln) for k in keys}
    add("key_counts: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    for tag in ("[BLAS_STAGE_FAIL]", "[RESIZE_DIAG]", "[WORLD_RESET]"):
        hits = [ln for ln in fl if tag in ln]
        if hits:
            add(f"--- {tag} (showing up to 20 of {len(hits)}) ---")
            lines.extend(hits[:10])
            if len(hits) > 20:
                add(f"  ... ({len(hits) - 20} omitted) ...")
                lines.extend(hits[-10:])
            elif len(hits) > 10:
                lines.extend(hits[10:])
    add("--- LAST 60 CALIBRATION LINES ---")
    lines.extend(fl[-60:])


def dump_src(path: Path, start_ln: int = 1, end_ln: int = 240) -> None:
    add("")
    add(f"=== SRC: {path} ===")
    if not path.is_file():
        add("(missing)")
        return
    fl = safe_read_lines(path)
    if fl is None:
        return
    s = max(1, start_ln)
    e = min(len(fl), end_ln) if end_ln > 0 else len(fl)
    add(f"lines={s}..{e} / {len(fl)}")
    for i in range(s, e + 1):
        add(f"{i:4d}: {fl[i - 1]}")


def grep_src(path: Path, needles, ctx: int = 4, max_hits: int = 24) -> None:
    add("")
    add(f"=== GREP: {path} ===")
    if not path.is_file():
        add("(missing)")
        return
    fl = safe_read_lines(path)
    if fl is None:
        return
    hits = 0
    last_hi = -1
    for i, ln in enumerate(fl):
        lo_ln = ln.lower()
        if any(n.lower() in lo_ln for n in needles):
            lo = max(0, i - ctx)
            hi = min(len(fl) - 1, i + ctx)
            if lo <= last_hi:
                lo = last_hi + 1
            for j in range(lo, hi + 1):
                add(f"{j + 1:5d}: {fl[j]}")
            add("---")
            last_hi = hi
            hits += 1
            if hits >= max_hits:
                add("... truncated hits ...")
                break


def dump_key_telemetry_summary(u_lines: list[str] | None, cal_lines: list[str] | None) -> None:
    add("")
    add("=== KEY TELEMETRY & ACTIVE GAMEPLAY SUMMARY ===")
    all_lines: list[str] = []
    if u_lines:
        all_lines.extend(u_lines)
    if cal_lines:
        all_lines.extend(cal_lines)
    if not all_lines:
        add("(no telemetry lines)")
        return

    for tag in ("[VPT_HW]", "[PRESENT_PACE]", "[VPT_SETTINGS]", "[SimpleFrontend]", "[TERRAIN_ATLAS]", "[HostStageV3]", "[CUTOUT_ATLAS]", "[StandaloneSF]", "[StandaloneVV]", "[RD_MODE]"):
        hits = [ln for ln in all_lines if tag in ln]
        if hits:
            show = hits[-3:] if tag in ("[VPT_SETTINGS]", "[TERRAIN_ATLAS]", "[HostStageV3]", "[CUTOUT_ATLAS]") else hits[-2:]
            for ln in show:
                add(f"  {ln}")

    # Active Gameplay [VPT_PERF]: explicitly separate real gameplay (p50 < 80 ms) from unfocused Low Power State
    perf_all = [ln for ln in all_lines if "[VPT_PERF]" in ln]
    perf_idle = [ln for ln in all_lines if "[VPT_PERF_IDLE]" in ln]
    p50_re = re.compile(r"p50=([0-9]+(?:\.[0-9]+)?)")
    active_perf = []
    filtered_low_power = len(perf_idle)
    for ln in perf_all:
        m = p50_re.search(ln)
        if m:
            try:
                if float(m.group(1)) >= 80.0:
                    filtered_low_power += 1
                    continue
            except ValueError:
                pass
        active_perf.append(ln)
    add(f"--- ACTIVE GAMEPLAY [VPT_PERF] (last 10 of {len(active_perf)} active; filtered_low_power={filtered_low_power}) ---")
    for ln in active_perf[-10:]:
        add(f"  {ln}")

    hstats = [ln for ln in all_lines if "[HorizonStats]" in ln]
    if hstats:
        add(f"--- RECENT [HorizonStats] (last 8 of {len(hstats)}) ---")
        for ln in hstats[-8:]:
            add(f"  {ln}")


def main() -> int:
    global RT_DIR, OUT_PATH
    ap = argparse.ArgumentParser(description="Collect unified BedrockInjector + VibrantPT + BedrockLOD diagnostics.")
    ap.add_argument("--runtime-dir", default=str(RT_DIR), help="Runtime directory containing logs/ and bedrock_mods.json")
    ap.add_argument("--out", default=str(OUT_PATH), help="Output audit report path")
    args = ap.parse_args()
    RT_DIR = Path(args.runtime_dir).resolve()
    OUT_PATH = Path(args.out).resolve()
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    lines.clear()
    lines.append("=== BEDROCKINJECTOR + VIBRANTPT + BEDROCKLOD UNIFIED AUDIT ===")
    lines.append(f"runtime_dir={RT_DIR}")

    add("")
    add("--- 1. UNIFIED RUNTIME LOGS, CRASH LOGS, HITCH DIGEST & CONFIGS ---")
    dump_text_smart(RT_DIR / "bedrock_mods.json", 120, 120)

    logs_dir = RT_DIR / "logs"
    if logs_dir.is_dir():
        unified_log = logs_dir / "bedrockinjector.log"
        cal_log = logs_dir / "vibrantpt_calibration.log"
        unified_mtime = 0.0
        try:
            if unified_log.is_file():
                unified_mtime = unified_log.stat().st_mtime
        except OSError:
            pass

        # Read bedrockinjector.log & vibrantpt_calibration.log once so key telemetry is ALWAYS preserved
        u_lines: list[str] | None = safe_read_lines(unified_log) if unified_log.is_file() else None
        cal_lines: list[str] | None = safe_read_lines(cal_log) if cal_log.is_file() else None
        dump_key_telemetry_summary(u_lines, cal_lines)

        if u_lines:
            parity_hits = [ln for ln in u_lines if ("[HostGenParity]" in ln or "SampleGrid OK" in ln or "World switched:" in ln)]
            if parity_hits:
                add("")
                add("=== HOST WORLDGEN PARITY & WORLD TRANSITIONS ===")
                lines.extend(parity_hits[:40])

        # Unified logs first
        dump_text_smart(unified_log, 100, 260, include_warn_err=True, preloaded=u_lines)
        dump_text_smart(logs_dir / "bedrockinjector_crash.log", 120, 120)
        dump_hitch_digest(logs_dir / "vibrantpt_hitch.log")
        dump_calibration_summary(cal_log)
        # Settings JSONs & any standalone fallback logs (omit obsolete legacy logs older than bedrockinjector.log)
        handled = {"bedrockinjector.log", "bedrockinjector_crash.log", "vibrantpt_hitch.log", "vibrantpt_calibration.log"}
        legacy_dups = {"bedrocklod.log", "vibrantpt_standalone.log", "bedrockinjector_host.log", "bedrocklod_crash.log", "vibrantpt_crash.log"}
        try:
            log_entries = sorted(os.listdir(logs_dir))
        except OSError:
            log_entries = []
        for fn in log_entries:
            lo = fn.lower()
            if lo in handled:
                continue
            fp = logs_dir / fn
            try:
                if not fp.is_file() or not lo.endswith((".log", ".json")):
                    continue
                if lo in legacy_dups and unified_mtime > 0.0 and fp.stat().st_mtime < unified_mtime:
                    continue
            except OSError:
                continue
            dump_text_smart(fp, 60, 140, include_warn_err=True)

    add("")
    add("=== LOD CACHE INVENTORY ===")
    cache_dir = RT_DIR / "lod_cache"
    if cache_dir.is_dir():
        try:
            for p in sorted(cache_dir.rglob("*")):
                try:
                    if p.is_file():
                        rel = p.relative_to(cache_dir)
                        mb = round(p.stat().st_size / 1048576.0, 2)
                        add(f"  {rel} ({mb} MB)")
                except OSError:
                    continue
        except OSError as e:
            add(f"  (scan error: {e})")

    add("")
    add("--- 2. WINDOWS EVENT LOG (EventID 1000, last 3) ---")
    try:
        r = subprocess.run(
            ["wevtutil", "qe", "Application", "/q:*[System[(EventID=1000)]]", "/f:text", "/c:3", "/rd:true"],
            capture_output=True, text=True, timeout=15
        )
        if r.returncode != 0:
            add(f"(wevtutil rc={r.returncode}: {(r.stderr or '').strip()})")
        else:
            add(r.stdout.strip() if r.stdout else "(empty)")
    except Exception as e:
        add(f"wevtutil err: {e}")

    add("")
    add("--- 3. KEY HOST + LOD + SHADER SOURCE EXCERPTS ---")
    dump_src(INJ_DIR / "offsets.json", 1, 120)
    dump_src(INJ_DIR / "src" / "host" / "BedrockHostApiV1.h", 1, 180)
    grep_src(INJ_DIR / "src" / "host" / "HostRuntime.cpp", ["Api_SampleTerrainGrid", "TryExtractLevelMetadataSync", "SampleGrid OK", "HostVehHandler"], ctx=5, max_hits=16)
    grep_src(BLOD_DIR / "mod" / "src" / "lod" / "LodManager.cpp", ["mHostGenGateMutex", "mDirtyLiveDl0Sections", "WorldPollerLoop", "SeederLoop", "World switched"], ctx=5, max_hits=18)
    grep_src(BLOD_DIR / "mod" / "src" / "render" / "HorizonRenderer.cpp", ["mShadowPendingUploads", "HorizonShadow", "HorizonStats", "RecordLodPasses"], ctx=5, max_hits=16)
    grep_src(VPT_DIR / "mod" / "shaders" / "translucent_composite.hlsl", ["ShadeReflHitT", "isFoliage", "TraceShadowVisibility"], ctx=5, max_hits=12)
    grep_src(VPT_DIR / "mod" / "shaders" / "composite_shared.hlsli", ["LookupCacheAtWorldHit", "isFoliage", "ApplyOutdoorFog"], ctx=5, max_hits=12)
    grep_src(VPT_DIR / "mod" / "src" / "dxr" / "AccelerationStructureManager.cpp", ["vertPoolBytes", "VertexUsedBytes", "Evict"], ctx=4, max_hits=12)

    OUT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"WROTE {OUT_PATH} ({OUT_PATH.stat().st_size / 1024.0:.1f} KB, {len(lines)} lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
