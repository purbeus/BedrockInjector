#!/usr/bin/env python3
"""
BedrockInjector Direct-Mode Developer CLI (stdlib-only, Python 3).
Single-command build/verify/stage/ACL, source probing, atomic patching, and git sync
across BedrockInjector, VibrantPT, and BedrockLOD.
"""
import argparse
import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

PROJECTS_ROOT = Path(__file__).resolve().parent.parent.parent
STABLE_RUNTIME_DIR = PROJECTS_ROOT / "BedrockRuntime"
V2_RUNTIME_DIR     = PROJECTS_ROOT / "BedrockRuntime_v2"
_XMAKE_FOUND  = shutil.which("xmake")
XMAKE_EXE     = Path(_XMAKE_FOUND) if _XMAKE_FOUND else Path(r"C:\Users\kaize\xmake\xmake.exe")

REPOS = {
    "injector":  PROJECTS_ROOT / "BedrockInjector",
    "vibrantpt": PROJECTS_ROOT / "VibrantPT",
    "lod":       PROJECTS_ROOT / "BedrockLOD",
}

STREAMLINE_DLLS = (
    "nvngx_dlss.dll",
    "nvngx_dlssd.dll",
    "sl.common.dll",
    "sl.dlss.dll",
    "sl.dlss_d.dll",
    "sl.interposer.dll",
    "sl.pcl.dll",
    "sl.reflex.dll",
)

DEFAULT_MODS_MANIFEST = {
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


def detect_is_v2_branch() -> bool:
    try:
        br = subprocess.check_output(
            ["git", "-C", str(REPOS["injector"]), "rev-parse", "--abbrev-ref", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        return br.startswith("dev/v2")
    except Exception:
        return False


def resolve_runtime_dir(explicit: str | None = None, force_v2: bool = False, force_stable: bool = False) -> Path:
    if explicit:
        return Path(explicit).resolve()
    if force_stable:
        return STABLE_RUNTIME_DIR
    if force_v2 or detect_is_v2_branch():
        return V2_RUNTIME_DIR
    return STABLE_RUNTIME_DIR
REPO_ALIASES = {
    "bedrockinjector": "injector",
    "injector":        "injector",
    "vibrantpt":       "vibrantpt",
    "vpt":             "vibrantpt",
    "bedrocklod":      "lod",
    "lod":             "lod",
}

ALLOWED_DEP_PREFIXES = ("api-ms-win-", "ext-ms-win-", "vcruntime", "msvcp", "ucrtbase")
ALLOWED_SYS_DLLS = {
    "kernel32.dll", "user32.dll", "gdi32.dll", "advapi32.dll", "shell32.dll", "ole32.dll",
    "imm32.dll", "d3d12.dll", "dxgi.dll", "d3dcompiler_47.dll", "ntdll.dll", "shlwapi.dll",
    "comdlg32.dll", "comctl32.dll", "ws2_32.dll", "bcrypt.dll", "version.dll", "dwmapi.dll",
    "windowscodecs.dll", "winhttp.dll",
}
FORBIDDEN_GIT_EXTS = (".dll", ".pdb", ".exe", ".log", ".csv", ".sqlite", ".sqlite-wal", ".sqlite-shm", ".lnk")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def run_cmd(cmd, cwd: Path | None = None, check: bool = True, stream: bool = False, label: str = "") -> subprocess.CompletedProcess:
    if not stream:
        res = subprocess.run(cmd, cwd=str(cwd) if cwd else None, text=True, capture_output=True)
        if check and res.returncode != 0:
            if res.stdout:
                print(res.stdout)
            if res.stderr:
                print(res.stderr, file=sys.stderr)
            raise SystemExit(f"[ERROR] Command failed (rc={res.returncode}): {cmd}")
        return res
    tag = label or (str(cmd[0]) if cmd else "cmd")
    t0 = time.monotonic()
    last_out = [t0]
    done = threading.Event()
    proc = subprocess.Popen(cmd, cwd=str(cwd) if cwd else None, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    def _hb():
        while not done.wait(15.0):
            if time.monotonic() - last_out[0] >= 14.5:
                el = int(time.monotonic() - t0)
                print(f"[{time.strftime('%H:%M:%S')}] ... still running {tag} (elapsed {el//60:02d}:{el%60:02d}, pid={proc.pid})", flush=True)
    threading.Thread(target=_hb, daemon=True).start()
    out_lines: list[str] = []
    try:
        assert proc.stdout is not None
        for ln in proc.stdout:
            last_out[0] = time.monotonic()
            sys.stdout.write(ln)
            sys.stdout.flush()
            out_lines.append(ln)
    finally:
        proc.wait()
        done.set()
    full_out = "".join(out_lines)
    if check and proc.returncode != 0:
        raise SystemExit(f"[ERROR] Command failed (rc={proc.returncode}): {cmd}")
    return subprocess.CompletedProcess(cmd, proc.returncode, full_out, "")


def find_dumpbin() -> Path | None:
    for root in (
        Path(r"C:\Program Files (x86)\Microsoft Visual Studio"),
        Path(r"C:\Program Files\Microsoft Visual Studio"),
    ):
        if not root.is_dir():
            continue
        matches = sorted(root.glob(r"*\*\VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe"), reverse=True)
        if matches:
            return matches[0]
    return None


def is_process_running(exe_name: str) -> bool:
    if os.name != "nt":
        return False
    res = subprocess.run(["tasklist", "/FI", f"IMAGENAME eq {exe_name}", "/NH"], text=True, capture_output=True)
    return exe_name.lower() in (res.stdout or "").lower()


def kill_if_running(exe_name: str) -> None:
    if is_process_running(exe_name):
        print(f"[direct_dev] Stopping running {exe_name}...")
        subprocess.run(["taskkill", "/F", "/IM", exe_name], text=True, capture_output=True)


def safe_copy(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        shutil.copy2(src, dst)
    except PermissionError:
        old = dst.with_name(dst.name + ".old")
        if old.exists():
            try:
                old.unlink()
            except OSError:
                old = dst.with_name(f"{dst.name}.old.{os.getpid()}")
        if dst.exists():
            dst.rename(old)
        shutil.copy2(src, dst)


def verify_binary_deps_and_exports(inspector: Path, bin_path: Path, expected_export: str | None = None) -> None:
    if "llvm-objdump" in inspector.name.lower():
        res = run_cmd([str(inspector), "-p", str(bin_path)])
        imp_start = res.stdout.find("The Import Tables:")
        exp_start = res.stdout.find("Export Table:")
        if imp_start >= 0:
            imp_txt = res.stdout[imp_start:exp_start] if exp_start > imp_start else res.stdout[imp_start:]
        else:
            imp_txt = res.stdout[:exp_start] if exp_start >= 0 else res.stdout
        for m in re.finditer(r"^\s*DLL Name:\s*(\S+\.dll)\s*$", imp_txt, re.IGNORECASE | re.MULTILINE):
            s = m.group(1).strip()
            lo = s.lower()
            if lo in ALLOWED_SYS_DLLS or lo.startswith(ALLOWED_DEP_PREFIXES):
                continue
            raise SystemExit(f"[ERROR] Unexpected non-system DLL import in {bin_path.name}: {s}")
        if expected_export:
            exp_idx = res.stdout.find("Export Table:")
            exp_txt = res.stdout[exp_idx:] if exp_idx >= 0 else res.stdout
            if not re.search(rf"\b{re.escape(expected_export)}\b", exp_txt):
                raise SystemExit(f"[ERROR] Missing export {expected_export} in {bin_path.name}")
        return
    res = run_cmd([str(inspector), "/NOLOGO", "/DEPENDENTS", str(bin_path)])
    for ln in res.stdout.splitlines():
        s = ln.strip()
        lo = s.lower()
        if not lo.endswith(".dll") or "dump of file" in lo:
            continue
        if lo in ALLOWED_SYS_DLLS or lo.startswith(ALLOWED_DEP_PREFIXES):
            continue
        raise SystemExit(f"[ERROR] Unexpected non-system DLL import in {bin_path.name}: {s}")
    if expected_export:
        exp = run_cmd([str(inspector), "/NOLOGO", "/EXPORTS", str(bin_path)])
        if not re.search(rf"\b{re.escape(expected_export)}\b", exp.stdout):
            raise SystemExit(f"[ERROR] Missing export {expected_export} in {bin_path.name}")


def cmd_build(args) -> int:
    RUNTIME_DIR = resolve_runtime_dir(
        explicit=getattr(args, "runtime_dir", None),
        force_v2=getattr(args, "v2", False),
        force_stable=getattr(args, "stable", False),
    )
    print(f"[direct_dev] Staging runtime directory: {RUNTIME_DIR}")
    target = args.target.lower()
    targets = ["injector", "vibrantpt", "lod"] if target == "all" else [REPO_ALIASES.get(target, target)]
    for t in targets:
        if t not in REPOS:
            raise SystemExit(f"[ERROR] Unknown build target: {args.target} (use all|injector|vibrantpt|lod)")

    if is_process_running("Minecraft.Windows.exe"):
        print("[WARN] Minecraft.Windows.exe is currently running! Staged DLLs may be locked until closed.", file=sys.stderr)
    kill_if_running("BedrockLauncher.exe")
    kill_if_running("BedrockInjector.exe")

    # 1. ABI verification gates
    if "vibrantpt" in targets or "injector" in targets:
        res = run_cmd([sys.executable, "tools/check_abi.py"], cwd=REPOS["vibrantpt"])
        print(res.stdout.strip())
    if "lod" in targets or "injector" in targets:
        res = run_cmd([sys.executable, "tools/check_abi.py"], cwd=REPOS["lod"])
        print(res.stdout.strip())

    # 2. xmake builds
    if not XMAKE_EXE.is_file():
        raise SystemExit(f"[ERROR] xmake not found at {XMAKE_EXE}")

    def ensure_xwin_cfg(repo_cwd: Path, sub_p: str | None = None) -> None:
        if os.name == "nt":
            return
        cfg_cmd = [str(XMAKE_EXE), "f"]
        if sub_p:
            cfg_cmd.extend(["-P", sub_p])
        cfg_cmd.extend(["-p", "windows", "-a", "x64", "--toolchain=xwin-clang-cl", "-m", "release", "-y"])
        run_cmd(cfg_cmd, cwd=repo_cwd, stream=True, label=f"xmake config {repo_cwd.name}")

    built_bins: list[tuple[Path, Path, str | None]] = []
    extra_copies: list[tuple[Path, Path]] = []
    dir_copies: list[tuple[Path, Path]] = []

    if "injector" in targets:
        print("[direct_dev] Building BedrockInjector (exe, launcher, dll, proxy)...", flush=True)
        ensure_xwin_cfg(REPOS["injector"])
        run_cmd([str(XMAKE_EXE), "build", "BedrockInjector", "BedrockLauncher", "BedrockInjectorDll", "BedrockProxyVersion"], cwd=REPOS["injector"], stream=True, label="BedrockInjector")
        rel = REPOS["injector"] / "build" / "windows" / "x64" / "release"
        built_bins.extend([
            (rel / "BedrockInjector.exe", RUNTIME_DIR / "BedrockInjector.exe", None),
            (rel / "BedrockLauncher.exe", RUNTIME_DIR / "BedrockLauncher.exe", None),
            (rel / "BedrockInjector.dll", RUNTIME_DIR / "BedrockInjector.dll", "BedrockInjector_QueryHostApiV1"),
        ])
        if (rel / "version.dll").is_file():
            built_bins.append((rel / "version.dll", RUNTIME_DIR / "proxy" / "version.dll", "GetFileVersionInfoW"))
        for pdb_src, pdb_dst in [
            (rel / "BedrockInjector.pdb", RUNTIME_DIR / "BedrockInjector.pdb"),
            (rel / "BedrockLauncher.pdb", RUNTIME_DIR / "BedrockLauncher.pdb"),
        ]:
            if pdb_src.is_file():
                extra_copies.append((pdb_src, pdb_dst))
        # Prefer BedrockInjector.dll.pdb (current xmake output); never overwrite with stale BedrockInjectorDll.pdb
        dll_pdb = rel / "BedrockInjector.dll.pdb"
        if not dll_pdb.is_file():
            dll_pdb = rel / "BedrockInjectorDll.pdb"
        if dll_pdb.is_file():
            extra_copies.append((dll_pdb, RUNTIME_DIR / "BedrockInjector.dll.pdb"))
        extra_copies.append((REPOS["injector"] / "offsets.json", RUNTIME_DIR / "offsets.json"))
        for bat in ("Collect-BedrockAudit.bat", "Package-Release.bat"):
            bp = REPOS["injector"] / "tools" / bat
            if bp.is_file():
                extra_copies.append((bp, RUNTIME_DIR / bat))

    if "vibrantpt" in targets:
        print("[direct_dev] Building VibrantPT (DXIL + DLL)...", flush=True)
        ensure_xwin_cfg(REPOS["vibrantpt"], "mod")
        run_cmd([str(XMAKE_EXE), "build", "-P", "mod", "VibrantPT"], cwd=REPOS["vibrantpt"], stream=True, label="VibrantPT")
        rel = REPOS["vibrantpt"] / "build" / "windows" / "x64" / "release"
        if not (rel / "VibrantPT.dll").is_file() and (REPOS["vibrantpt"] / "mod" / "build" / "windows" / "x64" / "release" / "VibrantPT.dll").is_file():
            rel = REPOS["vibrantpt"] / "mod" / "build" / "windows" / "x64" / "release"
        built_bins.append((rel / "VibrantPT.dll", RUNTIME_DIR / "VibrantPT" / "VibrantPT.dll", "VibrantPT_QueryInteropV1"))
        if (rel / "VibrantPT.pdb").is_file():
            extra_copies.append((rel / "VibrantPT.pdb", RUNTIME_DIR / "VibrantPT" / "VibrantPT.pdb"))
        for sub_name in ("packs", "sdk"):
            src_sub = REPOS["vibrantpt"] / sub_name
            if src_sub.is_dir():
                dir_copies.append((src_sub, RUNTIME_DIR / "VibrantPT" / sub_name))
        for cfg_name in ("offsets.json", "vibrantpt_biomes.json", "vibrantpt_clouds.json"):
            for cand in (REPOS["vibrantpt"] / "mod" / cfg_name, REPOS["vibrantpt"] / cfg_name):
                if cand.is_file():
                    extra_copies.append((cand, RUNTIME_DIR / "VibrantPT" / cfg_name))
                    break

    if "lod" in targets:
        print("[direct_dev] Building BedrockLOD (DLL + Seeder)...", flush=True)
        ensure_xwin_cfg(REPOS["lod"], "mod")
        run_cmd([str(XMAKE_EXE), "build", "-P", "mod", "BedrockLOD", "BedrockLOD-Seeder"], cwd=REPOS["lod"], stream=True, label="BedrockLOD")
        rel = REPOS["lod"] / "build" / "windows" / "x64" / "release"
        if not (rel / "BedrockLOD.dll").is_file() and (REPOS["lod"] / "mod" / "build" / "windows" / "x64" / "release" / "BedrockLOD.dll").is_file():
            rel = REPOS["lod"] / "mod" / "build" / "windows" / "x64" / "release"
        built_bins.extend([
            (rel / "BedrockLOD.dll",        RUNTIME_DIR / "BedrockLOD" / "BedrockLOD.dll", None),
            (rel / "BedrockLOD-Seeder.exe", RUNTIME_DIR / "BedrockLOD" / "BedrockLOD-Seeder.exe", None),
        ])
        for pdb_name in ("BedrockLOD.pdb", "BedrockLOD-Seeder.pdb"):
            if (rel / pdb_name).is_file():
                extra_copies.append((rel / pdb_name, RUNTIME_DIR / "BedrockLOD" / pdb_name))
        lod_off = REPOS["lod"] / "offsets.json"
        if lod_off.is_file():
            extra_copies.append((lod_off, RUNTIME_DIR / "BedrockLOD" / "offsets.json"))

    # 3. Verify imports & exports via dumpbin (Windows) or llvm-objdump (Linux cross-compile)
    if os.name == "nt":
        inspector = find_dumpbin()
        if inspector is None:
            raise SystemExit("[ERROR] dumpbin.exe not found in Visual Studio installation.")
    else:
        lo_bin = shutil.which("llvm-objdump")
        if not lo_bin:
            raise SystemExit("[ERROR] llvm-objdump not found in PATH for Linux PE verification.")
        inspector = Path(lo_bin)
    for src, _, exp in built_bins:
        verify_binary_deps_and_exports(inspector, src, exp)
    print(f"[direct_dev] {inspector.name} verified 0 forbidden imports & required exports across {len(built_bins)} binary(s).", flush=True)

    # 4. Stage files & verify exact SHA-256 parity
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    # Bootstrap Streamline DLLs & default manifest into isolated v2 runtime if missing (never mutates stable BedrockRuntime)
    if RUNTIME_DIR.resolve() != STABLE_RUNTIME_DIR.resolve():
        vpt_dst = RUNTIME_DIR / "VibrantPT"
        vpt_dst.mkdir(parents=True, exist_ok=True)
        vpt_stable = STABLE_RUNTIME_DIR / "VibrantPT"
        for dll in STREAMLINE_DLLS:
            dst_dll = vpt_dst / dll
            src_dll = vpt_stable / dll
            if not dst_dll.is_file() and src_dll.is_file():
                safe_copy(src_dll, dst_dll)
        for rel_cfg in (
            "VibrantPT/offsets.json",
            "VibrantPT/vibrantpt_biomes.json",
            "VibrantPT/vibrantpt_clouds.json",
            "BedrockLOD/offsets.json",
        ):
            dst_cfg = RUNTIME_DIR / rel_cfg
            src_cfg = STABLE_RUNTIME_DIR / rel_cfg
            if not dst_cfg.is_file() and src_cfg.is_file():
                safe_copy(src_cfg, dst_cfg)
        manifest_dst = RUNTIME_DIR / "bedrock_mods.json"
        if not manifest_dst.is_file():
            manifest_dst.write_text(json.dumps(DEFAULT_MODS_MANIFEST, indent=2) + "\n", encoding="utf-8")
    for src_d, dst_d in dir_copies:
        shutil.copytree(src_d, dst_d, dirs_exist_ok=True)
    for src, dst in extra_copies:
        if src.is_file():
            safe_copy(src, dst)
    print("[direct_dev] Staged binaries (built == staged SHA-256 parity):")
    for src, dst, _ in built_bins:
        safe_copy(src, dst)
        h_src = sha256_file(src)
        h_dst = sha256_file(dst)
        if h_src != h_dst:
            raise SystemExit(f"[ERROR] SHA-256 mismatch staging {src} -> {dst}")
        kb = dst.stat().st_size / 1024.0
        print(f"  {dst.name:24s} {kb:8.1f} KB  SHA256={h_dst}")

    # 5. Refresh AppContainer ACLs (/L avoids traversing symlinks; Windows-only)
    if not args.no_acl and os.name == "nt":
        (RUNTIME_DIR / "logs").mkdir(parents=True, exist_ok=True)
        (RUNTIME_DIR / "lod_cache").mkdir(parents=True, exist_ok=True)
        for path, perm in (
            (RUNTIME_DIR,               "*S-1-15-2-1:(OI)(CI)(RX)"),
            (RUNTIME_DIR / "logs",      "*S-1-15-2-1:(OI)(CI)(M)"),
            (RUNTIME_DIR / "lod_cache", "*S-1-15-2-1:(OI)(CI)(M)"),
        ):
            r = run_cmd(["icacls", str(path), "/grant", perm, "/T", "/L", "/Q"])
            print(f"[icacls] {path.name}: {r.stdout.strip().splitlines()[-1] if r.stdout.strip() else 'OK'}")

    print("[direct_dev] BUILD + VERIFY + STAGE + ACL COMPLETE.")
    return 0


def resolve_repo_path_checked(repo_key: str, rel_str: str) -> Path:
    repo_root = REPOS[repo_key].resolve()
    cand = (repo_root / rel_str).resolve()
    if not cand.is_relative_to(repo_root):
        raise SystemExit(f"[ERROR] Path escapes repository root '{repo_key}': {rel_str}")
    return cand


def resolve_repo_file(spec: str) -> tuple[str, Path, str | None]:
    parts = spec.split(":", 2)
    if len(parts) < 2:
        raise SystemExit(f"[ERROR] Invalid spec '{spec}'. Expected repo:relpath[:start-end]")
    repo_key = REPO_ALIASES.get(parts[0].lower())
    if repo_key is None:
        raise SystemExit(f"[ERROR] Unknown repo alias '{parts[0]}'")
    fp = resolve_repo_path_checked(repo_key, parts[1])
    extra = parts[2] if len(parts) == 3 else None
    return repo_key, fp, extra


def cmd_probe(args) -> int:
    out_dir = REPOS["injector"] / "docs" / "audits"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "direct_probe_latest.txt"
    lines = ["=== DIRECT-MODE SOURCE PROBE ==="]

    for spec in args.slices:
        _, fp, rng = resolve_repo_file(spec)
        lines.append("")
        lines.append(f"=== SLICE: {fp} ({rng or 'all'}) ===")
        if not fp.is_file():
            lines.append("(missing)")
            continue
        fl = fp.read_text(encoding="utf-8", errors="replace").splitlines()
        if not fl:
            lines.append("lines=0..0 / 0 (empty)")
            continue
        s, e = 1, len(fl)
        if rng:
            if "-" in rng:
                a, b = rng.split("-", 1)
                s = max(1, int(a)) if a else 1
                e = min(len(fl), int(b)) if b else len(fl)
            else:
                s = e = max(1, min(len(fl), int(rng)))
        lines.append(f"lines={s}..{e} / {len(fl)}")
        for i in range(s, e + 1):
            lines.append(f"{i:5d}: {fl[i - 1]}")

    for gspec in (args.grep or []):
        _, fp, pat = resolve_repo_file(gspec)
        lines.append("")
        lines.append(f"=== GREP: {fp} /{pat}/ ===")
        if not fp.is_file() or not pat:
            lines.append("(missing file or pattern)")
            continue
        rx = re.compile(pat, re.IGNORECASE)
        fl = fp.read_text(encoding="utf-8", errors="replace").splitlines()
        hits = 0
        for idx, ln in enumerate(fl):
            if rx.search(ln):
                lo = max(0, idx - 3)
                hi = min(len(fl) - 1, idx + 3)
                for j in range(lo, hi + 1):
                    mark = ">" if j == idx else " "
                    lines.append(f"{mark}{j + 1:5d}: {fl[j]}")
                lines.append("---")
                hits += 1
                if hits >= 40:
                    lines.append("... truncated after 40 hits ...")
                    break
        if hits == 0:
            lines.append("(0 matches)")

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[direct_dev] Wrote {out_path} ({out_path.stat().st_size / 1024.0:.1f} KB, {len(lines)} lines)")
    if not args.no_open:
        subprocess.Popen(["explorer.exe", f"/select,{out_path}"])
    return 0


def cmd_apply_patch(args) -> int:
    patch_path = Path(args.patch_json)
    if not patch_path.is_file():
        raise SystemExit(f"[ERROR] Patch file not found: {patch_path}")
    ops = json.loads(patch_path.read_text(encoding="utf-8"))
    if not isinstance(ops, list) or not ops:
        raise SystemExit("[ERROR] Patch JSON must be a non-empty array of edit objects.")

    # Phase 1: Load and validate 100% of anchors in memory (preserving exact CRLF/LF)
    file_texts: dict[Path, str] = {}
    orig_texts: dict[Path, str] = {}
    for idx, op in enumerate(ops):
        repo_key = REPO_ALIASES.get(str(op.get("repo", "")).lower())
        if repo_key is None:
            raise SystemExit(f"[ERROR] Edit #{idx}: invalid repo '{op.get('repo')}'")
        fp = resolve_repo_path_checked(repo_key, str(op.get("file", "")))
        if not fp.is_file():
            raise SystemExit(f"[ERROR] Edit #{idx}: file not found: {fp}")
        if fp not in file_texts:
            with fp.open("r", encoding="utf-8", newline="") as f:
                raw = f.read()
            file_texts[fp] = raw
            orig_texts[fp] = raw
        old = op["old"]
        new = op["new"]
        if not isinstance(old, str) or old == "":
            raise SystemExit(f"[ERROR] Edit #{idx} ({fp.name}): 'old' anchor must be a non-empty string.")
        # Match CRLF files cleanly if patch JSON uses LF
        cur_txt = file_texts[fp]
        if "\r\n" in cur_txt and "\r\n" not in old and "\n" in old:
            old = old.replace("\n", "\r\n")
            new = new.replace("\r\n", "\n").replace("\n", "\r\n")
        expected_cnt = int(op.get("count", 1))
        found_cnt = cur_txt.count(old)
        if expected_cnt > 0 and found_cnt != expected_cnt:
            raise SystemExit(
                f"[ERROR] Edit #{idx} ({fp.name}): anchor match count={found_cnt}, expected={expected_cnt}. "
                "Aborted atomically; 0 files modified."
            )
        if found_cnt == 0:
            raise SystemExit(f"[ERROR] Edit #{idx} ({fp.name}): anchor not found. Aborted atomically; 0 files modified.")
        file_texts[fp] = cur_txt.replace(old, new, expected_cnt) if expected_cnt > 0 else cur_txt.replace(old, new)

    # Phase 2: Commit all validated file writes atomically & print unified diff summary
    for fp, new_txt in file_texts.items():
        tmp = fp.with_name(f".{fp.name}.tmp.{os.getpid()}")
        with tmp.open("w", encoding="utf-8", newline="") as f:
            f.write(new_txt)
        os.replace(tmp, fp)
        diff = list(difflib.unified_diff(
            orig_texts[fp].splitlines(),
            new_txt.splitlines(),
            fromfile=f"a/{fp.name}",
            tofile=f"b/{fp.name}",
            n=2,
            lineterm="",
        ))
        added = sum(1 for d in diff if d.startswith("+") and not d.startswith("+++"))
        removed = sum(1 for d in diff if d.startswith("-") and not d.startswith("---"))
        print(f"[patch] {fp}: +{added}/-{removed} lines")

    if args.build:
        b_args = argparse.Namespace(target=args.build, no_acl=False)
        return cmd_build(b_args)
    return 0


def cmd_git_sync(args) -> int:
    msg = args.message.strip()
    if not msg:
        raise SystemExit("[ERROR] Commit message must be non-empty.")

    for name, repo in REPOS.items():
        st = run_cmd(["git", "status", "--porcelain", "-uall"], cwd=repo).stdout.splitlines()
        if not st:
            sha = run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=repo).stdout.strip()
            branch = run_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo).stdout.strip()
            print(f"[git-sync] {repo.name} ({branch}): clean @ {sha}")
            continue

        # Hygiene gate: refuse forbidden binaries/logs/audits across all individual files (including renames & untracked dirs)
        for ln in st:
            raw_path = ln[3:].strip()
            candidates = [p.strip().strip('"') for p in raw_path.split(" -> ")]
            for rel in candidates:
                lo = rel.replace("\\", "/").lower()
                if "docs/audits/" in lo or any(lo.endswith(ext) for ext in FORBIDDEN_GIT_EXTS):
                    raise SystemExit(f"[ERROR] Refusing to stage forbidden artifact in {repo.name}: {rel}")

        run_cmd(["git", "add", "-A"], cwd=repo)
        run_cmd(["git", "commit", "-m", msg], cwd=repo)
        branch = run_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo).stdout.strip()
        run_cmd(["git", "push", "origin", branch], cwd=repo)
        sha = run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=repo).stdout.strip()
        print(f"[git-sync] {repo.name} ({branch}): committed & pushed @ {sha}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="BedrockInjector Direct-Mode Dev CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    pb = sub.add_parser("build", help="ABI-check, xmake-build, dumpbin-verify, stage, and apply ACLs")
    pb.add_argument("target", nargs="?", default="all", help="all | injector | vibrantpt | lod")
    pb.add_argument("--no-acl", action="store_true", help="Skip icacls refresh")
    pb.add_argument("--runtime-dir", default=None, help="Explicit staging directory override")
    pb.add_argument("--v2", action="store_true", help="Force staging into BedrockRuntime_v2")
    pb.add_argument("--stable", action="store_true", help="Force staging into stable BedrockRuntime")
    pb.set_defaults(func=cmd_build)

    pp = sub.add_parser("probe", help="Dump source slices and regex greps into direct_probe_latest.txt")
    pp.add_argument("slices", nargs="*", help="repo:relpath:start-end")
    pp.add_argument("--grep", action="append", help="repo:relpath:pattern")
    pp.add_argument("--no-open", action="store_true", help="Do not open Explorer window")
    pp.set_defaults(func=cmd_probe)

    pa = sub.add_parser("apply-patch", help="Atomic all-or-nothing multi-file find/replace patcher")
    pa.add_argument("patch_json", help="Path to JSON patch list")
    pa.add_argument("--build", default=None, help="Optional build target after applying patch")
    pa.set_defaults(func=cmd_apply_patch)

    pg = sub.add_parser("git-sync", help="Verify git hygiene, commit, and push all dirty repos")
    pg.add_argument("message", help="Commit message")
    pg.set_defaults(func=cmd_git_sync)

    args = p.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
