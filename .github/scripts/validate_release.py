#!/usr/bin/env python3
"""Require precisely the release bump produced by the trusted base revision."""

import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FILES = ("README.md", "pyproject.toml", "src/sbx/__init__.py", "uv.lock")


def validate(base: str, head: str, version: str) -> None:
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version):
        raise SystemExit("release version must match ASCII x.y.z, without leading zeros")

    def git(*args: str) -> bytes:
        return subprocess.check_output(["git", "-C", str(ROOT), *args])

    diff = ("--cached", base) if head == "--staged" else (base, head)
    changed = git("diff", "--name-only", *diff, "--").decode().splitlines()
    if set(changed) != set(FILES):
        raise SystemExit("release must change exactly README.md and the three version files")
    for line in git("diff", "--raw", "--no-renames", *diff, "--").splitlines():
        old_mode, new_mode = line.split()[:2]
        if old_mode.removeprefix(b":") != new_mode:
            raise SystemExit("release must not change file modes")
    with tempfile.TemporaryDirectory(prefix="sbx-release-") as temporary:
        staging = Path(temporary)
        script = ".github/scripts/bump_version.py"
        for name in (*FILES, script):
            path = staging / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(git("show", f"{base}:{name}"))
        subprocess.run([sys.executable, str(staging / script), version], check=True)
        for name in FILES:
            revision = "" if head == "--staged" else head
            if git("show", f"{revision}:{name}") != (staging / name).read_bytes():
                raise SystemExit(f"unexpected release changes in {name}")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("usage: validate_release.py BASE HEAD|--staged VERSION")
    validate(*sys.argv[1:])
