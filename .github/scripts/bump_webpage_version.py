#!/usr/bin/env python3

import re
import sys
from pathlib import Path

VERSION_RE = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}\Z")
MARKER_RE = re.compile(r"<!-- sbx-release-version -->v(\d+\.\d+\.\d+)<!-- /sbx-release-version -->")
LEGACY_RE = re.compile(
    r"uv tool install git\+https://github\.com/nueces/sbx\.git@" + MARKER_RE.pattern
)
WHEEL_RE = re.compile(
    r'uv tool install (?:--no-build --with "\$\{SBX_CRYPTOGRAPHY_WHEEL:\?\}" )?'
    r"https://github\.com/nueces/sbx/releases/download/[^\s<]+"
)
PLATFORMS = ("linux_x86_64", "macosx_12_0_x86_64", "macosx_12_0_arm64")
INTEL_OPTIONS = '--no-build --with "${SBX_CRYPTOGRAPHY_WHEEL:?}" '
INTEL_NOTE = (
    '<span class="comment"># Intel macOS requires a local cryptography build: '
    "https://github.com/nueces/sbx/blob/main/docs/install-intel-macos.md</span>\n"
)


def commands(version: str) -> list[str]:
    return [
        f"uv tool install {INTEL_OPTIONS if platform == 'macosx_12_0_x86_64' else ''}"
        f"https://github.com/nueces/sbx/releases/download/v{version}/"
        f"sbx-{version}-py3-none-{platform}.whl"
        for platform in PLATFORMS
    ]


def bump(version: str, path: Path) -> None:
    if not VERSION_RE.fullmatch(version):
        raise SystemExit("version must match ASCII x.y.z, without leading zeros")
    text = path.read_text(encoding="utf-8")
    legacy = list(LEGACY_RE.finditer(text))
    wheels = list(WHEEL_RE.finditer(text))
    markers = list(MARKER_RE.finditer(text))
    if legacy:
        if len(legacy) != 1 or wheels or len(markers) != 2 or markers[0][1] != markers[1][1]:
            raise SystemExit("expected one legacy command and matching footer marker")
        start, end = legacy[0].span()
    else:
        if len(wheels) != 3 or len(markers) != 1:
            raise SystemExit("expected three wheel commands and one footer marker")
        expected = commands(markers[0][1])
        old_commands = [command.replace(INTEL_OPTIONS, "") for command in expected]
        observed = [match[0] for match in wheels]
        if observed not in (expected, old_commands):
            raise SystemExit("invalid or mixed-version website wheel commands")
        start, end = wheels[0].start(), wheels[-1].end()
        if text[start:end] != '\n<span class="prompt">$</span> '.join(observed):
            raise SystemExit("invalid website install section")
    install = '\n<span class="prompt">$</span> '.join(commands(version))
    if INTEL_NOTE not in text:
        line_start = text.rfind("\n", 0, start) + 1
        text = text[:line_start] + INTEL_NOTE + text[line_start:start] + install + text[end:]
    else:
        text = text[:start] + install + text[end:]
    text, count = MARKER_RE.subn(
        f"<!-- sbx-release-version -->v{version}<!-- /sbx-release-version -->", text
    )
    if count != 1:
        raise SystemExit("expected one footer version marker")
    path.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: bump_webpage_version.py x.y.z path/to/index.html")
    bump(sys.argv[1], Path(sys.argv[2]))
