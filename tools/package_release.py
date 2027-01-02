#!/usr/bin/env python3
r"""
Portable Release Packager for BedrockInjector + VibrantPT + BedrockLOD (stdlib-only, Python 3).
Builds a clean, laptop-ready ZIP under C:\Users\kaize\Documents\Projects\Releases\ with
SHA256SUMS.txt, Setup-And-Launch.bat (UAC + ACL + VCRedist + Game Pass check), and README_INSTALL.txt.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

PROJECTS_ROOT      = Path(__file__).resolve().parent.parent.parent
STABLE_RUNTIME_DIR = PROJECTS_ROOT / "BedrockRuntime"
V2_RUNTIME_DIR     = PROJECTS_ROOT / "BedrockRuntime_v2"
STABLE_RELEASES    = PROJECTS_ROOT / "Releases"
V2_RELEASES        = PROJECTS_ROOT / "Releases_v2"

REPOS = {
    "BedrockInjector": PROJECTS_ROOT / "BedrockInjector",
    "VibrantPT":       PROJECTS_ROOT / "VibrantPT",
    "BedrockLOD":      PROJECTS_ROOT / "BedrockLOD",
}


def detect_is_v2_branch() -> bool:
    try:
        br = subprocess.check_output(
            ["git", "-C", str(REPOS["BedrockInjector"]), "rev-parse", "--abbrev-ref", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        return br.startswith("dev/v2")
    except Exception:
        return False


def build_binary_parity(runtime_dir: Path) -> list[tuple[Path, Path, str]]:
    return [
        (REPOS["BedrockInjector"] / "build/windows/x64/release/BedrockInjector.exe",  runtime_dir / "BedrockInjector.exe",                 "BedrockInjector.exe"),
        (REPOS["BedrockInjector"] / "build/windows/x64/release/BedrockLauncher.exe",  runtime_dir / "BedrockLauncher.exe",                 "BedrockLauncher.exe"),
        (REPOS["BedrockInjector"] / "build/windows/x64/release/BedrockInjector.dll",  runtime_dir / "BedrockInjector.dll",                 "BedrockInjector.dll"),
        (REPOS["BedrockInjector"] / "build/windows/x64/release/version.dll",          runtime_dir / "proxy/version.dll",                   "SteamDeck/version.dll"),
        (REPOS["VibrantPT"]       / "build/windows/x64/release/VibrantPT.dll",        runtime_dir / "VibrantPT/VibrantPT.dll",             "VibrantPT/VibrantPT.dll"),
        (REPOS["BedrockLOD"]      / "build/windows/x64/release/BedrockLOD.dll",       runtime_dir / "BedrockLOD/BedrockLOD.dll",           "BedrockLOD/BedrockLOD.dll"),
        (REPOS["BedrockLOD"]      / "build/windows/x64/release/BedrockLOD-Seeder.exe", runtime_dir / "BedrockLOD/BedrockLOD-Seeder.exe", "BedrockLOD/BedrockLOD-Seeder.exe"),
    ]

STREAMLINE_DLLS = [
    "nvngx_dlss.dll",
    "nvngx_dlssd.dll",
    "sl.common.dll",
    "sl.dlss.dll",
    "sl.dlss_d.dll",
    "sl.interposer.dll",
    "sl.pcl.dll",
    "sl.reflex.dll",
]

PORTABLE_MANIFEST = {
    "schemaVersion": 1,
    "mods": [
        {
            "id": "bedrockinjector_host",
            "name": "BedrockInjector Host Runtime",
            "dll": "BedrockInjector.dll",
            "offsets": "offsets.json",
            "log": "bedrockinjector.log",
            "enabled": True,
            "priority": 5,
        },
        {
            "id": "vibrantpt",
            "name": "VibrantPT",
            "dll": "VibrantPT\\VibrantPT.dll",
            "offsets": "VibrantPT\\offsets.json",
            "log": "bedrockinjector.log",
            "enabled": True,
            "priority": 10,
        },
        {
            "id": "bedrocklod",
            "name": "BedrockLOD",
            "dll": "BedrockLOD\\BedrockLOD.dll",
            "offsets": "BedrockLOD\\offsets.json",
            "log": "bedrockinjector.log",
            "enabled": True,
            "priority": 20,
        },
    ],
}

SETUP_AND_LAUNCH_BAT = r"""@echo off
setlocal EnableExtensions EnableDelayedExpansion
title BedrockInjector Suite - Setup & Launch

:: 1. Self-elevate via UAC once so AppContainer ACLs can be applied cleanly
set "SELF_BAT=%~f0"
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [Setup] Requesting Administrator permission to configure AppContainer ACLs...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:SELF_BAT -Verb RunAs"
    exit /b 0
)

set "ROOT=%~dp0"
if "!ROOT:~-1!"=="\" set "ROOT=!ROOT:~0,-1!"
cd /d "!ROOT!"

echo ====================================================================
echo   BedrockInjector Suite (VibrantPT + BedrockLOD) - First-Time Setup
echo ====================================================================

:: 2. Unblock Mark-of-the-Web on extracted files (uses $env:ROOT to prevent command injection)
echo [1/6] Unblocking downloaded files...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem -LiteralPath $env:ROOT -Recurse -File | Unblock-File -ErrorAction SilentlyContinue"

:: 3. Create writable AppContainer runtime folders & apply ACLs (/L avoids traversing symlinks)
echo [2/6] Configuring UWP AppContainer permissions (S-1-15-2-1)...
if not exist "!ROOT!\logs" mkdir "!ROOT!\logs"
if not exist "!ROOT!\lod_cache" mkdir "!ROOT!\lod_cache"
icacls "!ROOT!" /grant "*S-1-15-2-1:(OI)(CI)(RX)" /T /L /Q
if errorlevel 1 (
    echo [ERROR] icacls failed on "!ROOT!".
    pause
    exit /b 1
)
icacls "!ROOT!\logs" /grant "*S-1-15-2-1:(OI)(CI)(M)" /T /L /Q
if errorlevel 1 (
    echo [ERROR] icacls failed on "!ROOT!\logs".
    pause
    exit /b 1
)
icacls "!ROOT!\lod_cache" /grant "*S-1-15-2-1:(OI)(CI)(M)" /T /L /Q
if errorlevel 1 (
    echo [ERROR] icacls failed on "!ROOT!\lod_cache".
    pause
    exit /b 1
)

:: 4. Check installed Minecraft Bedrock (Game Pass / Microsoft Store) version
echo [3/6] Checking installed Minecraft Bedrock (Microsoft.MinecraftUWP)...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$p = Get-AppxPackage -Name 'Microsoft.MinecraftUWP' | Select-Object -First 1; if ($p) { Write-Host ('  Found: ' + $p.PackageFullName + ' (Version ' + $p.Version + ')') } else { Write-Host '  [WARN] Microsoft.MinecraftUWP not detected. Install Minecraft Bedrock via Xbox / Store first.' }"

:: 5. Check Visual C++ 2015-2022 x64 Redistributable (/MD runtime)
echo [4/6] Checking Visual C++ 2015-2022 x64 Redistributable...
set "VC_MISSING=0"
if not exist "%SystemRoot%\System32\VCRUNTIME140_1.dll" set "VC_MISSING=1"
if not exist "%SystemRoot%\System32\MSVCP140.dll" set "VC_MISSING=1"
if "!VC_MISSING!"=="1" (
    echo   [WARN] Visual C++ 2015-2022 x64 Redistributable DLLs missing in System32!
    set "INSTALL_VC=Y"
    set /p INSTALL_VC="  Install Microsoft.VCRedist.2015+.x64 via winget now? [Y/n]: "
    if /i not "!INSTALL_VC!"=="N" (
        winget install --id Microsoft.VCRedist.2015+.x64 -e --accept-package-agreements --accept-source-agreements
        if errorlevel 1 (
            echo   [WARN] winget install failed. Download VC++ 2015-2022 x64 Redistributable from Microsoft manually.
        )
    )
) else (
    echo   VC++ 2015-2022 x64 Redistributable: OK
)

:: 6. Create Desktop shortcut BedrockInjector.lnk
echo [5/6] Creating Desktop shortcut (BedrockInjector.lnk)...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ws = New-Object -ComObject WScript.Shell; $lnk = $ws.CreateShortcut([Environment]::GetFolderPath('Desktop') + '\BedrockInjector.lnk'); $lnk.TargetPath = Join-Path $env:ROOT 'BedrockLauncher.exe'; $lnk.WorkingDirectory = $env:ROOT; $lnk.Description = 'Launch Minecraft Bedrock with VibrantPT & BedrockLOD'; $lnk.Save()"

:: 7. Launch BedrockLauncher.exe
echo [6/6] Launching BedrockLauncher.exe...
start "" "!ROOT!\BedrockLauncher.exe"
endlocal
exit /b 0
"""

README_INSTALL_TXT = r"""================================================================================
  BedrockInjector Suite (VibrantPT + BedrockLOD) — Portable Install Guide
  Target: Retail Minecraft Bedrock 1.26.7101.0 (PE 6B1C57C1_149EE000, Win64)
================================================================================

5-STEP QUICK START (Desktop & RTX 3050 4 GB Game Pass Laptops)
--------------------------------------------------------------------------------
1. EXTRACT TO A PERMANENT FOLDER
   Extract this ZIP to a clean local path (e.g., C:\Games\BedrockRuntime\).
   Do NOT run directly from inside the ZIP or from OneDrive/Temp folders.

2. RUN Setup-And-Launch.bat (ONE TIME)
   Double-click Setup-And-Launch.bat and accept the UAC prompt. It will:
     - Unblock extracted binaries (Mark-of-the-Web)
     - Apply required UWP AppContainer ACLs (S-1-15-2-1 RX on root, M on logs & lod_cache)
     - Check your installed Minecraft Bedrock (Game Pass / Microsoft Store) version
     - Check for Visual C++ 2015-2022 x64 Redistributable (offering winget install if missing)
     - Create a Desktop shortcut ("BedrockInjector") and open BedrockLauncher.exe

3. OPTIMUS LAPTOP GPU SETTING (RTX 3050 4 GB Laptops)
   Open Windows Settings -> System -> Display -> Graphics:
     - Find "Minecraft for Windows" -> Options -> select "High performance (NVIDIA GeForce RTX 3050)".
   BedrockInjector + VibrantPT + BedrockLOD automatically detect <= 5 GB dedicated VRAM
   and activate the LowVram4GB tier (<= 340 MB VibrantPT, <= 96 MB BedrockLOD, 1024^2 shadows).

4. RECOMMENDED IN-GAME BEDROCK VIDEO SETTINGS
   - Graphics Mode: Vibrant Visuals
   - Resolution: 100% Native (1920x1080 on 1080p laptops, 3840x2160 on 4K desktops)
     (DLSS Ray Reconstruction handles internal ray-tracing upscaling cleanly.)
   - Native Render Distance:
       * RTX 3050 4 GB Laptop: 8 to 12 chunks native + 96 to 128 chunks BedrockLOD
       * 8-12 GB+ Desktop GPU: 16 to 26 chunks native + 256 to 512 chunks BedrockLOD

5. IN-GAME CONTROLS & DIAGNOSTICS
   - F8 : Open/close VibrantPT Control Panel (Path Tracing, DLSS-RR / FSR / XeSS, Style Packs, BedrockLOD tab)
   - F9 : Open/close BedrockLOD Horizon Panel (LOD Render Distance, Distant Shadows, HostWorldGen)
   - Logs: check logs\bedrockinjector.log and logs\bedrockinjector_crash.log (if any).
   - Offline Seeder: use BedrockLauncher's "Run LevelDB Seeder" button to pre-seed large local saves.
   - Steam Deck / Linux (WineGDK / BedrockOnLinux): see SteamDeck\README_STEAMDECK.txt.
"""

STEAMDECK_INSTALL_SH = r"""#!/usr/bin/env bash
set -euo pipefail

# Non-destructive Steam Deck / BedrockOnLinux installer for BedrockInjector Suite v2.0
# Places version.dll + BedrockRuntime files alongside Minecraft.Windows.exe without touching dxgi.dll.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SUITE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ $# -lt 1 ]]; then
    echo "Usage: $0 <path-to-Minecraft-Windows-exe-directory>"
    echo "Example: $0 \"\$HOME/Games/BedrockOnLinux/Minecraft\""
    exit 1
fi

GAME_DIR="$(cd "$1" && pwd)"
if [[ ! -f "${GAME_DIR}/Minecraft.Windows.exe" ]]; then
    echo "[ERROR] Minecraft.Windows.exe not found in: ${GAME_DIR}"
    exit 1
fi

if [[ -e "${GAME_DIR}/dxgi.dll" ]]; then
    echo "[INFO] Detected existing dxgi.dll (e.g. OptiScaler) — leaving dxgi.dll completely untouched."
fi

echo "[1/3] Installing version.dll proxy loader into ${GAME_DIR}..."
cp -f "${SCRIPT_DIR}/version.dll" "${GAME_DIR}/version.dll"

echo "[2/3] Linking/copying BedrockInjector runtime into ${GAME_DIR}/BedrockRuntime..."
mkdir -p "${GAME_DIR}/BedrockRuntime/logs" "${GAME_DIR}/BedrockRuntime/lod_cache"
for item in BedrockInjector.dll bedrock_mods.json offsets.json VibrantPT BedrockLOD; do
    if [[ -e "${SUITE_ROOT}/${item}" ]]; then
        cp -rf "${SUITE_ROOT}/${item}" "${GAME_DIR}/BedrockRuntime/"
    fi
done
cp -f "${SUITE_ROOT}/bedrock_mods.json" "${GAME_DIR}/bedrock_mods.json"

# Copy optional cross-vendor upscaler DLLs (AMD FSR / Intel XeSS) if supplied in SteamDeck/ or VibrantPT/
for dll in amd_fidelityfx_loader_dx12.dll amd_fidelityfx_upscaler_dx12.dll amd_fidelityfx_dx12.dll libxess.dll; do
    if [[ -f "${SCRIPT_DIR}/${dll}" ]]; then
        cp -f "${SCRIPT_DIR}/${dll}" "${GAME_DIR}/BedrockRuntime/VibrantPT/${dll}"
        echo "  [Upscaler] Installed optional ${dll} from SteamDeck/"
    elif [[ -f "${SUITE_ROOT}/VibrantPT/${dll}" ]]; then
        cp -f "${SUITE_ROOT}/VibrantPT/${dll}" "${GAME_DIR}/BedrockRuntime/VibrantPT/${dll}"
        echo "  [Upscaler] Installed optional ${dll} from VibrantPT/"
    fi
done

echo "[3/3] Done! Add this Steam / Lutris / BedrockOnLinux launch option:"
echo ""
echo '  WINEDLLOVERRIDES="version=n,b" %command%'
echo ""
echo "Recommended on Steam Deck (RDNA 2, 15W): Graphics Mode = Simple, AMD FSR or Intel XeSS."
"""

README_STEAMDECK_TXT = r"""================================================================================
  BedrockInjector Suite v2.0 — Steam Deck / WineGDK / BedrockOnLinux Guide
  Target: Retail Minecraft Bedrock 1.26.7101.0 under WineGDK / Proton
================================================================================

1. QUICK INSTALL (NON-DESTRUCTIVE)
   Extract the release ZIP to a folder on your Steam Deck (e.g. ~/BedrockSuite)
   and run:
     chmod +x ~/BedrockSuite/SteamDeck/install_steamdeck_bedrockonlinux.sh
     ~/BedrockSuite/SteamDeck/install_steamdeck_bedrockonlinux.sh "/path/to/MinecraftDir"

   This installs SteamDeck/version.dll (17 System32 ordinals) beside
   Minecraft.Windows.exe and NEVER touches dxgi.dll (OptiScaler safe).

2. REQUIRED LAUNCH OPTION
   Set your Steam / BedrockOnLinux launch options to:
     WINEDLLOVERRIDES="version=n,b" %command%

3. GRAPHICS & UPSCALER NOTES (RDNA 2 / VAN GOGH)
   - Zero NVIDIA DLLs required: under Wine/Proton, VibrantPT automatically
     bypasses sl.interposer.dll and activates CrossVendorUpscaler (AMD FSR or
     Intel XeSS) paired with the built-in RR-free Demodulated SVGF denoiser.
   - Optional Upscaler DLLs: drop amd_fidelityfx_upscaler_dx12.dll (FSR 3.1.6+)
     or libxess.dll (XeSS DP4a) into BedrockRuntime/VibrantPT/ for temporal
     upscaling; without them, VibrantPT cleanly runs SVGF + native passthrough.
   - Recommended Mode: Simple Graphics Mode (GPU-driven Track 1 terrain +
     unified actor G-buffer + Handheld15W / LowVram4GB profile: <= 340 MB
     VibrantPT, <= 96 MB BedrockLOD).
   - Check BedrockRuntime/logs/bedrockinjector_proxy.log to confirm priority
     load order: BedrockInjector.dll (5) -> VibrantPT.dll (10) -> BedrockLOD.dll (20).
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def run_cmd(cmd, cwd: Path | None = None) -> subprocess.CompletedProcess:
    res = subprocess.run(cmd, cwd=str(cwd) if cwd else None, text=True, capture_output=True)
    if res.returncode != 0:
        if res.stdout:
            print(res.stdout)
        if res.stderr:
            print(res.stderr, file=sys.stderr)
        raise SystemExit(f"[ERROR] Command failed (rc={res.returncode}): {cmd}")
    return res


def assert_portable_text(path: Path) -> None:
    txt = path.read_text(encoding="utf-8", errors="replace")
    for bad in ("c:\\users\\", "c:/users/", "\\kaize\\", "/kaize/"):
        if bad in txt.lower():
            raise SystemExit(f"[ERROR] Hardcoded user path ('{bad}') found in portable config: {path}")


def do_git_release(tag: str) -> None:
    print(f"[release] Executing --git-release for tag {tag}...")
    for name, repo in REPOS.items():
        st = run_cmd(["git", "status", "--porcelain", "-uall"], cwd=repo).stdout.strip()
        if st:
            raise SystemExit(f"[ERROR] Repo {name} has uncommitted changes; aborting --git-release:\n{st}")
        if name != "VibrantPT":
            br = run_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo).stdout.strip()
            if br != "main":
                raise SystemExit(f"[ERROR] Repo {name} is on branch '{br}', expected 'main' for --git-release.")

    # Merge VibrantPT refactor/vibrantpt-interop -> main
    vpt = REPOS["VibrantPT"]
    cur_branch = run_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=vpt).stdout.strip()
    if cur_branch != "main":
        run_cmd(["git", "checkout", "main"], cwd=vpt)
        run_cmd(["git", "merge", "--no-ff", cur_branch, "-m", f"Merge {cur_branch} into main for {tag}"], cwd=vpt)

    for name, repo in REPOS.items():
        run_cmd(["git", "tag", "-f", "--", tag], cwd=repo)
        run_cmd(["git", "push", "origin", "main"], cwd=repo)
        run_cmd(["git", "push", "origin", "refs/tags/" + tag], cwd=repo)
        sha = run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=repo).stdout.strip()
        print(f"  [git] {name} main + {tag} pushed @ {sha}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Package portable BedrockInjector Suite release ZIP")
    ap.add_argument("--tag", required=True, help="Release tag (e.g., v1.0.0 or v2.0-phase0)")
    ap.add_argument("--git-release", action="store_true", help="Tag and push all 3 repos (main only unless --v2)")
    ap.add_argument("--no-open", action="store_true", help="Do not open Explorer highlighting the output ZIP")
    ap.add_argument("--dry-run", action="store_true", help="Validate ABI, SHA-256 parity, configs, and Steam Deck bundle without writing ZIP")
    ap.add_argument("--v2", action="store_true", help="Package from BedrockRuntime_v2 into Releases_v2")
    ap.add_argument("--runtime-dir", default=None, help="Explicit runtime directory override")
    ap.add_argument("--out-dir", default=None, help="Explicit release output directory override")
    args = ap.parse_args()

    is_v2 = args.v2 or detect_is_v2_branch()
    RUNTIME_DIR  = Path(args.runtime_dir).resolve() if args.runtime_dir else (V2_RUNTIME_DIR if is_v2 else STABLE_RUNTIME_DIR)
    RELEASES_DIR = Path(args.out_dir).resolve()     if args.out_dir     else (V2_RELEASES if is_v2 else STABLE_RELEASES)
    BINARY_PARITY = build_binary_parity(RUNTIME_DIR)
    print(f"[release] Runtime source: {RUNTIME_DIR}")
    print(f"[release] Release output: {RELEASES_DIR}")

    tag = args.tag.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", tag) or ".." in tag:
        raise SystemExit(f"[ERROR] Invalid --tag '{tag}'. Expected alphanumeric/._- (1..64 chars, no '..').")
    if args.git_release and is_v2:
        raise SystemExit("[ERROR] Refusing --git-release onto main while on dev/v2 branch. Push dev/v2-multiplatform via direct_dev.py git-sync instead.")

    # 0. Verify ABI guards before packaging
    for repo_name in ("VibrantPT", "BedrockLOD"):
        abi_script = REPOS[repo_name] / "tools" / "check_abi.py"
        if abi_script.is_file():
            res = run_cmd([sys.executable, str(abi_script)], cwd=REPOS[repo_name])
            print(res.stdout.strip())

    # 1. Verify built-vs-staged SHA-256 parity across all 7 binaries (including version.dll proxy)
    print(f"[release] Verifying built == staged SHA-256 parity across all {len(BINARY_PARITY)} binaries...")
    staged_hashes: dict[str, str] = {}
    for built, staged, arc in BINARY_PARITY:
        if not built.is_file():
            raise SystemExit(f"[ERROR] Missing built binary: {built}")
        if not staged.is_file():
            raise SystemExit(f"[ERROR] Missing staged binary: {staged}")
        hb = sha256_file(built)
        hs = sha256_file(staged)
        if hb != hs:
            raise SystemExit(f"[ERROR] Built vs staged SHA-256 mismatch for {arc}: built={hb} staged={hs}")
        staged_hashes[arc] = hs
        print(f"  OK {arc:34s} SHA256={hs}")

    # 2. Verify all 8 Streamline / NGX DLLs
    vpt_rt = RUNTIME_DIR / "VibrantPT"
    for dll in STREAMLINE_DLLS:
        p = vpt_rt / dll
        if not p.is_file():
            raise SystemExit(f"[ERROR] Missing Streamline/NGX DLL: {p}")
    print(f"[release] Verified all {len(STREAMLINE_DLLS)} Streamline/NGX DLLs present.")

    # 3. Verify portable configs & packs/sdk
    portable_files: list[tuple[Path, str]] = [
        (RUNTIME_DIR / "offsets.json",                 "offsets.json"),
        (RUNTIME_DIR / "VibrantPT/offsets.json",       "VibrantPT/offsets.json"),
        (RUNTIME_DIR / "VibrantPT/vibrantpt_biomes.json", "VibrantPT/vibrantpt_biomes.json"),
        (RUNTIME_DIR / "VibrantPT/vibrantpt_clouds.json", "VibrantPT/vibrantpt_clouds.json"),
        (RUNTIME_DIR / "BedrockLOD/offsets.json",      "BedrockLOD/offsets.json"),
    ]
    mat_props = RUNTIME_DIR / "VibrantPT/material_properties.json"
    if not mat_props.is_file():
        mat_props = REPOS["VibrantPT"] / "mod/config/material_properties.json"
    if mat_props.is_file():
        portable_files.append((mat_props, "VibrantPT/material_properties.json"))
    for fp, arc in portable_files:
        if not fp.is_file():
            raise SystemExit(f"[ERROR] Missing required config: {fp}")
        assert_portable_text(fp)

    for sub in ("packs", "sdk"):
        d = vpt_rt / sub
        if not d.is_dir():
            raise SystemExit(f"[ERROR] Missing VibrantPT/{sub} directory: {d}")
        for f in sorted(d.rglob("*")):
            if f.is_file():
                if f.suffix.lower() in (".json", ".hlsli", ".hlsl", ".txt", ".md"):
                    assert_portable_text(f)
                portable_files.append((f, f"VibrantPT/{f.relative_to(vpt_rt).as_posix()}"))

    if args.dry_run:
        print(f"[release] DRY RUN OK: {len(BINARY_PARITY)} binaries, {len(STREAMLINE_DLLS)} Streamline DLLs, "
              f"{len(portable_files)} portable configs/packs, plus SteamDeck/ (version.dll, install_steamdeck_bedrockonlinux.sh, README_STEAMDECK.txt).")
        return 0

    # 4. Build ZIP atomically + SHA256SUMS.txt
    RELEASES_DIR.mkdir(parents=True, exist_ok=True)
    zip_path = RELEASES_DIR / f"BedrockInjector-Suite-{tag}-win64.zip"
    tmp_zip  = RELEASES_DIR / f".BedrockInjector-Suite-{tag}-win64.zip.tmp.{os.getpid()}"
    sums_path = RELEASES_DIR / "SHA256SUMS.txt"

    arc_entries: list[tuple[str, str]] = []
    try:
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for _, staged, arc in BINARY_PARITY:
                data = staged.read_bytes()
                h = hashlib.sha256(data).hexdigest().upper()
                if h != staged_hashes[arc]:
                    raise SystemExit(f"[ERROR] Staged binary changed mid-package: {arc}")
                zf.writestr(arc, data)
                arc_entries.append((arc, h))
            for dll in STREAMLINE_DLLS:
                p = vpt_rt / dll
                arc = f"VibrantPT/{dll}"
                data = p.read_bytes()
                zf.writestr(arc, data)
                arc_entries.append((arc, hashlib.sha256(data).hexdigest().upper()))
            for fp, arc in portable_files:
                data = fp.read_bytes()
                zf.writestr(arc, data)
                arc_entries.append((arc, hashlib.sha256(data).hexdigest().upper()))

            manifest_bytes = (json.dumps(PORTABLE_MANIFEST, indent=2) + "\n").encode("utf-8")
            zf.writestr("bedrock_mods.json", manifest_bytes)
            arc_entries.append(("bedrock_mods.json", hashlib.sha256(manifest_bytes).hexdigest().upper()))

            setup_bytes = SETUP_AND_LAUNCH_BAT.replace("\n", "\r\n").encode("utf-8")
            zf.writestr("Setup-And-Launch.bat", setup_bytes)
            arc_entries.append(("Setup-And-Launch.bat", hashlib.sha256(setup_bytes).hexdigest().upper()))

            readme_bytes = README_INSTALL_TXT.replace("\n", "\r\n").encode("utf-8")
            zf.writestr("README_INSTALL.txt", readme_bytes)
            arc_entries.append(("README_INSTALL.txt", hashlib.sha256(readme_bytes).hexdigest().upper()))

            sd_sh_bytes = STEAMDECK_INSTALL_SH.replace("\r\n", "\n").encode("utf-8")
            zf.writestr("SteamDeck/install_steamdeck_bedrockonlinux.sh", sd_sh_bytes)
            arc_entries.append(("SteamDeck/install_steamdeck_bedrockonlinux.sh", hashlib.sha256(sd_sh_bytes).hexdigest().upper()))

            sd_readme_bytes = README_STEAMDECK_TXT.replace("\r\n", "\n").encode("utf-8")
            zf.writestr("SteamDeck/README_STEAMDECK.txt", sd_readme_bytes)
            arc_entries.append(("SteamDeck/README_STEAMDECK.txt", hashlib.sha256(sd_readme_bytes).hexdigest().upper()))

            ver_str = tag.lstrip("vV") or tag
            ver_bytes = (ver_str + "\n").encode("utf-8")
            zf.writestr("version.txt", ver_bytes)
            arc_entries.append(("version.txt", hashlib.sha256(ver_bytes).hexdigest().upper()))

            # Ensure empty logs/ & lod_cache/ placeholders are cleanly structured (no .sqlite/.log leaked)
            empty_sha = hashlib.sha256(b"").hexdigest().upper()
            for keep_arc in ("logs/.keep", "lod_cache/.keep"):
                zf.writestr(keep_arc, b"")
                arc_entries.append((keep_arc, empty_sha))
        os.replace(tmp_zip, zip_path)
    except Exception:
        if tmp_zip.exists():
            tmp_zip.unlink(missing_ok=True)
        raise

    zip_sha = sha256_file(zip_path)
    zip_mb = zip_path.stat().st_size / (1024.0 * 1024.0)

    sum_lines = [
        f"{zip_sha}  {zip_path.name}",
        "",
        "# Included archive contents (SHA-256):",
    ]
    for arc, h in arc_entries:
        sum_lines.append(f"{h}  {arc}")
    tmp_sums = RELEASES_DIR / f".SHA256SUMS.txt.tmp.{os.getpid()}"
    tmp_sums.write_text("\n".join(sum_lines) + "\n", encoding="utf-8")
    os.replace(tmp_sums, sums_path)

    print(f"[release] Packaged {zip_path} ({zip_mb:.2f} MB, {len(arc_entries)} files)")
    print(f"[release] ZIP SHA-256: {zip_sha}")
    print(f"[release] Checksums:   {sums_path}")

    if args.git_release:
        do_git_release(tag)
        print("")
        print("Publish GitHub Release with (no gh CLI required — uses Git Credential Manager + GitHub REST API):")
        print(f'  python "{Path(__file__).resolve().parent / "publish_release.py"}" --tag {tag} --notes "Portable Win64 release of BedrockInjector + VibrantPT + BedrockLOD for retail Bedrock 1.26.7101.0."')

    if not args.no_open:
        subprocess.Popen(["explorer.exe", f"/select,{zip_path}"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
