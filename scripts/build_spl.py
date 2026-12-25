#!/usr/bin/env python3
"""Package TA-remmap-ai-security into a clean Splunkbase-ready .spl archive."""

from __future__ import annotations

import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_DIR = ROOT / "TA-remmap-ai-security"
DIST_DIR = ROOT / "dist"
APP_ID = "TA-remmap-ai-security"
VERSION = "0.1.0"


def build_spl(out_dir: Path = DIST_DIR) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    archive_path = out_dir / f"{APP_ID}-{VERSION}.spl"
    with tarfile.open(archive_path, "w:gz") as tf:
        for path in sorted(APP_DIR.rglob("*")):
            rel_parts = path.relative_to(APP_DIR).parts
            if any(part.startswith(".") or part == "__pycache__" for part in rel_parts):
                continue
            if path.suffix in (".pyc", ".pyo"):
                continue
            arcname = f"{APP_ID}/{path.relative_to(APP_DIR).as_posix()}"
            info = tf.gettarinfo(path, arcname=arcname)
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            if path.is_dir():
                info.mode = 0o755
                tf.addfile(info)
            else:
                info.mode = 0o755 if path.suffix == ".py" else 0o644
                with path.open("rb") as fh:
                    tf.addfile(info, fh)
    return archive_path


if __name__ == "__main__":
    out = build_spl()
    print(f"Built {out} ({out.stat().st_size} bytes)")
