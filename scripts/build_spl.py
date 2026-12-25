#!/usr/bin/env python3
"""Package TA-remmap-ai-security into clean Splunkbase-ready .spl and .tar.gz archives."""

from __future__ import annotations

import shutil
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_DIR = ROOT / "TA-remmap-ai-security"
DIST_DIR = ROOT / "dist"
APP_ID = "TA-remmap-ai-security"
VERSION = "0.1.2"

EXCLUDED_DIRS = {"local", "__pycache__"}


def _skip(rel_parts: tuple[str, ...], suffix: str) -> bool:
    if any(part.startswith(".") or part in EXCLUDED_DIRS for part in rel_parts):
        return True
    return suffix in (".pyc", ".pyo")


def build_spl(out_dir: Path = DIST_DIR) -> Path:
    """Write <APP_ID>-<VERSION>.spl and an identical .tar.gz copy; return the .spl path."""
    out_dir.mkdir(parents=True, exist_ok=True)
    archive_path = out_dir / f"{APP_ID}-{VERSION}.spl"
    with tarfile.open(archive_path, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        root_info = tf.gettarinfo(APP_DIR, arcname=APP_ID)
        root_info.uid = root_info.gid = 0
        root_info.uname = root_info.gname = "root"
        root_info.mode = 0o755
        tf.addfile(root_info)
        for path in sorted(APP_DIR.rglob("*")):
            rel = path.relative_to(APP_DIR)
            if _skip(rel.parts, path.suffix):
                continue
            if path.is_symlink():
                continue
            info = tf.gettarinfo(path, arcname=f"{APP_ID}/{rel.as_posix()}")
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            if path.is_dir():
                info.mode = 0o755
                tf.addfile(info)
            else:
                info.mode = 0o755 if path.suffix == ".py" else 0o644
                with path.open("rb") as fh:
                    tf.addfile(info, fh)
    shutil.copyfile(archive_path, out_dir / f"{APP_ID}-{VERSION}.tar.gz")
    return archive_path


if __name__ == "__main__":
    out = build_spl()
    print(f"Built {out} ({out.stat().st_size} bytes)")
    tgz = out.with_suffix(".tar.gz")
    print(f"Built {tgz} ({tgz.stat().st_size} bytes)")
