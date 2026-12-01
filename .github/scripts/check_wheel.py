#!/usr/bin/env python3
"""Inspect the exact wheel that CI will install and publish."""

import sys
import zipfile
from pathlib import Path

TARGETS = {
    "linux_x86_64": "linux-amd64",
    "macosx_12_0_x86_64": "darwin-amd64",
    "macosx_12_0_arm64": "darwin-arm64",
}


def check(path: Path) -> None:
    tag = path.stem.split("-", 2)[2]
    platform = tag.removeprefix("py3-none-")
    worker = f"sbx/gateway_runtime/bin/sbx-gateway-{TARGETS[platform]}"
    mediator = {
        f"sbx/gateway_runtime/mediator/{name}"
        for name in ("launch.py", "hardening.py", "sbx_gateway_mediator.py", "sbx_gateway_web.py")
    }
    with zipfile.ZipFile(path) as wheel:
        names = wheel.namelist()
        assert {name for name in names if "/gateway_runtime/bin/" in name} == {worker}
        assert {name for name in names if "/gateway_runtime/mediator/" in name} == mediator
        (metadata,) = [name for name in names if name.endswith(".dist-info/WHEEL")]
        text = wheel.read(metadata).decode()
        assert f"Tag: {tag}\n" in text and "Root-Is-Purelib: false\n" in text
        assert wheel.getinfo(worker).external_attr >> 16 & 0o111 == 0o111
        assert wheel.read(worker), "empty worker"
        for name in mediator:
            assert wheel.read(name), f"empty mediator asset: {name}"


def check_release(directory: Path, version: str) -> None:
    expected = {f"sbx-{version}-py3-none-{platform}.whl" for platform in TARGETS}
    assert {path.name for path in directory.iterdir()} == expected, "unexpected release assets"
    for name in sorted(expected):
        check(directory / name)


if __name__ == "__main__":
    if len(sys.argv) == 3:
        check_release(Path(sys.argv[1]), sys.argv[2])
    else:
        check(Path(sys.argv[1]))
