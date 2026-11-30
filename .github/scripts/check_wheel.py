#!/usr/bin/env python3
"""Inspect the exact wheel that CI will install and publish."""

import sys
import zipfile
from pathlib import Path


def check(path: Path) -> None:
    targets = {
        "linux_x86_64": "linux-amd64",
        "macosx_12_0_x86_64": "darwin-amd64",
        "macosx_12_0_arm64": "darwin-arm64",
    }
    tag = path.stem.split("-", 2)[2]
    platform = tag.removeprefix("py3-none-")
    worker = f"sbx/gateway_runtime/bin/sbx-gateway-{targets[platform]}"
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


if __name__ == "__main__":
    check(Path(sys.argv[1]))
