#!/usr/bin/env python3
"""
BedrockInjector Suite GitHub Release Publisher (pure Python 3 stdlib, zero gh CLI dependency).

Authenticates via Git Credential Manager (`git credential fill` for github.com) and uploads
the packaged release ZIP + SHA256SUMS.txt to GitHub Releases via the REST API, marking the
release as Latest and verifying the public `/releases/latest` endpoint for auto-updates.

Usage:
  python tools/publish_release.py --tag v1.1.10 --notes "Release notes..."
  python tools/publish_release.py --tag v1.1.10 --notes-file path/to/notes.md
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DEFAULT_REPO = "purbeus/BedrockInjector"
WORKSPACE_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_RELEASES_DIR = WORKSPACE_ROOT / "Releases"


def get_github_token() -> str:
    env_tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if env_tok and env_tok.strip():
        return env_tok.strip()
    proc = subprocess.run(
        ["git", "credential", "fill"],
        input="protocol=https\nhost=github.com\n\n",
        text=True,
        capture_output=True,
        check=True,
    )
    for line in proc.stdout.splitlines():
        if line.startswith("password="):
            tok = line.split("=", 1)[1].strip()
            if tok:
                return tok
    raise RuntimeError(
        "No GitHub token found. Sign in via Git Credential Manager (`git push`) "
        "or set GITHUB_TOKEN."
    )


def api_req(
    url: str,
    token: str | None = None,
    method: str = "GET",
    data: bytes | None = None,
    content_type: str = "application/json",
) -> tuple[int, dict]:
    headers = {
        "User-Agent": "BedrockInjector-ReleasePublisher/1.0",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if data is not None:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=300) as resp:
        raw = resp.read()
        parsed = json.loads(raw.decode("utf-8")) if raw else {}
        return resp.status, parsed


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Publish packaged BedrockInjector Suite ZIP + SHA256SUMS.txt to GitHub Releases (no gh CLI required)"
    )
    ap.add_argument("--tag", required=True, help="Release tag (e.g., v1.1.10)")
    ap.add_argument("--repo", default=DEFAULT_REPO, help=f"GitHub owner/repo (default: {DEFAULT_REPO})")
    ap.add_argument("--title", default=None, help="Release title (default: 'BedrockInjector Suite <tag>')")
    ap.add_argument("--notes", default=None, help="Release notes markdown string")
    ap.add_argument("--notes-file", default=None, help="Path to a UTF-8 markdown file containing release notes")
    ap.add_argument("--releases-dir", default=str(DEFAULT_RELEASES_DIR), help="Directory containing ZIP + SHA256SUMS.txt")
    ap.add_argument("--draft", action="store_true", help="Create/update release as draft")
    ap.add_argument("--prerelease", action="store_true", help="Mark release as prerelease")
    args = ap.parse_args()

    tag = args.tag.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", tag) or ".." in tag:
        raise SystemExit(f"[ERROR] Invalid --tag '{tag}'.")

    title = args.title or f"BedrockInjector Suite {tag}"
    if args.notes_file:
        notes = Path(args.notes_file).read_text(encoding="utf-8")
    elif args.notes is not None:
        notes = args.notes
    else:
        notes = (
            f"Portable Win64 release of BedrockInjector + VibrantPT + BedrockLOD ({tag}) "
            "for retail Minecraft Bedrock 1.26.7101.0."
        )

    releases_dir = Path(args.releases_dir)
    zip_path = releases_dir / f"BedrockInjector-Suite-{tag}-win64.zip"
    sums_path = releases_dir / "SHA256SUMS.txt"
    assets = [
        (zip_path, "application/zip"),
        (sums_path, "text/plain"),
    ]
    for path, _ in assets:
        if not path.is_file():
            raise SystemExit(f"[ERROR] Missing packaged asset: {path}")

    token = get_github_token()
    repo = args.repo.strip()
    make_latest = "false" if (args.draft or args.prerelease) else "true"

    try:
        _, rel = api_req(f"https://api.github.com/repos/{repo}/releases/tags/{urllib.parse.quote(tag)}", token)
        print(f"[publish] Found existing release id={rel['id']} for {tag}; updating...")
        payload = json.dumps({
            "tag_name": tag,
            "name": title,
            "body": notes,
            "draft": bool(args.draft),
            "prerelease": bool(args.prerelease),
            "make_latest": make_latest,
        }).encode("utf-8")
        _, rel = api_req(
            f"https://api.github.com/repos/{repo}/releases/{rel['id']}",
            token,
            method="PATCH",
            data=payload,
        )
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
        print(f"[publish] Creating new GitHub Release {tag} on {repo}...")
        payload = json.dumps({
            "tag_name": tag,
            "target_commitish": "main",
            "name": title,
            "body": notes,
            "draft": bool(args.draft),
            "prerelease": bool(args.prerelease),
            "make_latest": make_latest,
        }).encode("utf-8")
        _, rel = api_req(
            f"https://api.github.com/repos/{repo}/releases",
            token,
            method="POST",
            data=payload,
        )

    upload_base = rel["upload_url"].split("{", 1)[0]
    existing_assets = {a["name"]: a["id"] for a in rel.get("assets", [])}

    for path, ctype in assets:
        if path.name in existing_assets:
            print(f"[publish] Replacing existing asset {path.name}...")
            api_req(
                f"https://api.github.com/repos/{repo}/releases/assets/{existing_assets[path.name]}",
                token,
                method="DELETE",
            )
        size_mb = path.stat().st_size / (1024.0 * 1024.0)
        print(f"[publish] Uploading {path.name} ({size_mb:.2f} MB)...")
        data = path.read_bytes()
        u = f"{upload_base}?name={urllib.parse.quote(path.name)}"
        _, uploaded = api_req(u, token, method="POST", data=data, content_type=ctype)
        print(f"  OK {uploaded['name']} ({uploaded['size']} bytes) -> {uploaded['browser_download_url']}")

    if not args.draft and not args.prerelease:
        _, latest = api_req(f"https://api.github.com/repos/{repo}/releases/latest", token=None)
        print(f"[verify] Public /releases/latest -> tag={latest['tag_name']} url={latest['html_url']}")
        for a in latest.get("assets", []):
            print(f"  asset: {a['name']} ({a['size']} bytes)")
        if latest.get("tag_name") != tag:
            print(
                f"[WARN] Public /releases/latest returned '{latest.get('tag_name')}', expected '{tag}'.",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
