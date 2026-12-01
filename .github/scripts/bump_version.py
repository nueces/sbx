#!/usr/bin/env python3

import re
import sys
from pathlib import Path

VERSION_RE = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:\.dev(?:0|[1-9][0-9]*))?\Z")
ROOT = Path(__file__).resolve().parents[2]


def replace_once(path: Path, pattern: str, repl: str) -> None:
    text = path.read_text(encoding="utf-8")
    new, count = re.subn(pattern, repl, text, count=1, flags=re.MULTILINE)
    if count != 1:
        raise SystemExit(f"expected one version match in {path.relative_to(ROOT)}")
    path.write_text(new, encoding="utf-8")


PLATFORMS = ("linux_x86_64", "macosx_12_0_x86_64", "macosx_12_0_arm64")
INTEL_OPTIONS = '--no-build --with "${SBX_CRYPTOGRAPHY_WHEEL:?}" '
INSTALL_RE = re.compile(
    r"^uv tool install (?:git\+https://github\.com/nueces/sbx\.git@v\S+|"
    r'(?:--no-build --with "\$\{SBX_CRYPTOGRAPHY_WHEEL:\?\}" )?'
    r"https://github\.com/nueces/sbx/releases/download/\S+)$",
    re.MULTILINE,
)


def release_install(version: str) -> str:
    return "\n".join(
        f"uv tool install {INTEL_OPTIONS if platform == 'macosx_12_0_x86_64' else ''}"
        f"https://github.com/nueces/sbx/releases/download/v{version}/"
        f"sbx-{version}-py3-none-{platform}.whl"
        for platform in PLATFORMS
    )


def update_install(text: str, version: str) -> str:
    matches = list(INSTALL_RE.finditer(text))
    if len(matches) not in (1, 3):
        raise SystemExit("expected one legacy or three wheel install commands")
    old = text[matches[0].start() : matches[-1].end()]
    if len(matches) == 1:
        if not re.fullmatch(
            r"uv tool install git\+https://github\.com/nueces/sbx\.git@v\d+\.\d+\.\d+", old
        ):
            raise SystemExit("invalid legacy install command")
    else:
        found = re.search(r"/download/v(\d+\.\d+\.\d+)/", old)
        if found is None or old not in (
            release_install(found[1]),
            release_install(found[1]).replace(INTEL_OPTIONS, ""),
        ):
            raise SystemExit("invalid or mixed-version wheel install commands")
    return text[: matches[0].start()] + release_install(version) + text[matches[-1].end() :]


def bump(version: str) -> None:
    if not VERSION_RE.fullmatch(version):
        raise SystemExit("version must match ASCII x.y.z or x.y.z.devN, without leading zeros")

    readme = ROOT / "README.md"
    updated_readme = (
        update_install(readme.read_text(encoding="utf-8"), version)
        if ".dev" not in version
        else None
    )
    replace_once(ROOT / "pyproject.toml", r'^version = "[^"]+"$', f'version = "{version}"')
    replace_once(
        ROOT / "src/sbx/__init__.py",
        r'^__version__ = "[^"]+"$',
        f'__version__ = "{version}"',
    )
    replace_once(
        ROOT / "uv.lock",
        r'(?m)(^name = "sbx"\nversion = ")[^"]+("$)',
        rf"\g<1>{version}\2",
    )
    if updated_readme is not None:
        readme.write_text(updated_readme, encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: bump_version.py x.y.z[.devN]")
    bump(sys.argv[1])
