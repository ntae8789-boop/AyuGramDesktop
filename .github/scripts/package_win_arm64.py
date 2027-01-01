#!/usr/bin/env python3
"""Verify ARM64 PE binaries and package AyuGram portable ZIP."""

import hashlib
import os
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path


def assert_arm64_pe(path: Path) -> tuple[int, int]:
    if not path.is_file():
        raise FileNotFoundError(f"Missing binary: {path}")
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise RuntimeError(f"{path} is not a valid PE file (missing MZ header)")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 6 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise RuntimeError(f"{path} is not a valid PE file (missing PE signature)")
    machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
    size_mb = len(data) / (1024 * 1024)
    print(f"{path.name}: size={size_mb:.2f} MB, PE Machine=0x{machine:04X}", flush=True)
    if machine != 0xAA64:
        raise RuntimeError(
            f"{path} is not ARM64 (expected 0xAA64, got 0x{machine:04X})"
        )
    return len(data), machine


def find_seven_zip() -> str | None:
    found = shutil.which("7z")
    if found:
        return found
    for candidate in (
        r"C:\Program Files\7-Zip\7z.exe",
        r"C:\Program Files (x86)\7-Zip\7z.exe",
    ):
        if Path(candidate).is_file():
            return candidate
    return None


def create_zip(stage_dir: Path, zip_path: Path) -> None:
    if zip_path.exists():
        zip_path.unlink()
    seven_zip = find_seven_zip()
    if seven_zip:
        print(f"Using 7-Zip at {seven_zip}", flush=True)
        res = subprocess.run(
            [seven_zip, "a", "-tzip", "-mx9", str(zip_path), "."],
            cwd=str(stage_dir),
        )
        if res.returncode == 0 and zip_path.is_file():
            return
        print(
            f"7-Zip returned {res.returncode}; falling back to Python zipfile",
            flush=True,
        )
        if zip_path.exists():
            zip_path.unlink()

    print("Packing with Python zipfile (ZIP_DEFLATED, level 9)", flush=True)
    with zipfile.ZipFile(
        zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as zf:
        for file_path in sorted(stage_dir.rglob("*")):
            if file_path.is_file():
                zf.write(file_path, file_path.relative_to(stage_dir).as_posix())


def main() -> int:
    tbuild = Path(os.environ["TBUILD"])
    repo_name = os.environ["REPO_NAME"]
    app_version = os.environ["APP_VERSION"]
    workspace = Path(os.environ["GITHUB_WORKSPACE"])

    out_dir = tbuild / repo_name / "out" / "Release"
    if not out_dir.is_dir():
        raise FileNotFoundError(f"Release output directory not found: {out_dir}")

    exe_path = out_dir / "AyuGram.exe"
    helper_path = out_dir / "modules" / "arm64" / "TelegramWidgetHelper.exe"
    if not helper_path.is_file():
        matches = list(out_dir.rglob("TelegramWidgetHelper.exe"))
        if matches:
            helper_path = matches[0]

    if not exe_path.is_file() or not helper_path.is_file():
        print(f"Listing files in {out_dir}:", flush=True)
        for p in sorted(out_dir.rglob("*")):
            if p.is_file() and len(p.relative_to(out_dir).parts) <= 4:
                print("  ", p.relative_to(out_dir), flush=True)

    exe_size, _ = assert_arm64_pe(exe_path)
    helper_size, _ = assert_arm64_pe(helper_path)

    stage_dir = workspace / "release_stage" / "AyuGram"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True)
    shutil.copy2(exe_path, stage_dir / exe_path.name)

    modules_src = out_dir / "modules"
    if modules_src.is_dir():
        shutil.copytree(modules_src, stage_dir / "modules")
    else:
        rel_helper = helper_path.relative_to(out_dir)
        dst_helper = stage_dir / rel_helper
        dst_helper.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(helper_path, dst_helper)

    dist_dir = workspace / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    zip_name = f"AyuGram-v{app_version}-win-arm64-portable.zip"
    zip_path = dist_dir / zip_name

    create_zip(stage_dir, zip_path)

    with zipfile.ZipFile(zip_path, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise RuntimeError(f"ZIP integrity check failed on member: {bad}")
        members = zf.namelist()
        print("ZIP contents:", members, flush=True)

    h = hashlib.sha256()
    with zip_path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    digest = h.hexdigest().lower()

    sha_path = dist_dir / f"{zip_name}.sha256"
    sha_path.write_text(f"{digest}  {zip_name}\n", encoding="ascii")
    zip_mb = zip_path.stat().st_size / (1024 * 1024)
    print(f"Packaged: {zip_name} ({zip_mb:.2f} MB), SHA256: {digest}", flush=True)

    github_env = os.environ.get("GITHUB_ENV")
    if github_env:
        with open(github_env, "a", encoding="utf-8") as f:
            f.write(f"ZIP_NAME={zip_name}\n")
            f.write(f"ZIP_SHA256={digest}\n")

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write(
                f"## AyuGram Desktop v{app_version} (Windows ARM64)\n\n"
                f"- `AyuGram.exe`: {exe_size / (1024 * 1024):.2f} MB (`0xAA64` ARM64)\n"
                f"- `{helper_path.relative_to(out_dir).as_posix()}`: {helper_size / (1024 * 1024):.2f} MB (`0xAA64` ARM64)\n"
                f"- `{zip_name}`: {zip_mb:.2f} MB\n"
                f"- SHA-256: `{digest}`\n"
            )

    return 0


if __name__ == "__main__":
    sys.exit(main())
