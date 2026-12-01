#!/usr/bin/env python3
"""Check the installed, locally built Intel dependency without publishing it."""

import importlib.metadata
import json
import subprocess
import sys
import zipfile
from email.parser import Parser
from pathlib import Path


def check(wheel: Path, version: str) -> None:
    with zipfile.ZipFile(wheel) as archive:
        (metadata,) = [name for name in archive.namelist() if name.endswith(".dist-info/METADATA")]
        package = Parser().parsestr(archive.read(metadata).decode())
        assert package["Name"] == "cryptography" and package["Version"] == version
        assert "x86_64" in wheel.name or "universal2" in wheel.name
    installed = importlib.metadata.distribution("cryptography")
    assert installed.version == version
    source = json.loads(installed.read_text("direct_url.json"))
    assert source["url"] == wheel.resolve().as_uri(), (
        "cryptography did not come from the local wheel"
    )
    extensions = list(Path(installed.locate_file("cryptography")).rglob("*.so"))
    assert extensions, "cryptography native extension is missing"
    for extension in extensions:
        linked = subprocess.check_output(["/usr/bin/otool", "-L", str(extension)], text=True)
        print(linked)
        assert all(
            name not in linked
            for name in ("/libssl", "/libcrypto", "/opt/homebrew/", "/usr/local/")
        ), "cryptography depends on external Homebrew/OpenSSL libraries"


if __name__ == "__main__":
    check(Path(sys.argv[1]), sys.argv[2])
