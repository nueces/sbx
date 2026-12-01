import json
import os
import subprocess
import tomllib
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_release_packaging import load_script

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("install_format", ["git", "bare-wheels", "intel-wheels"])
def test_readme_install_migrations(install_format):
    bump = load_script("bump_version")
    old = "uv tool install git+https://github.com/nueces/sbx.git@v1.0.0"
    if install_format != "git":
        old = bump.release_install("1.0.0")
        if install_format == "bare-wheels":
            old = old.replace(bump.INTEL_OPTIONS, "")
    assert bump.update_install(old, "2.0.0") == bump.release_install("2.0.0")


@pytest.mark.parametrize("set_wheel", [False, True])
def test_intel_command_requires_local_wheel_and_quotes_spaces(tmp_path, set_wheel):
    command = load_script("bump_version").release_install("1.0.0").splitlines()[1]
    uv = tmp_path / "uv"
    uv.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$CALLS"\n')
    uv.chmod(0o755)
    calls = tmp_path / "calls"
    wheel = tmp_path / "local directory" / "cryptography.whl"
    env = {**os.environ, "PATH": str(tmp_path), "CALLS": str(calls)}
    env.pop("SBX_CRYPTOGRAPHY_WHEEL", None)
    if set_wheel:
        env["SBX_CRYPTOGRAPHY_WHEEL"] = str(wheel)
    result = subprocess.run(["/bin/bash", "-c", command], env=env, capture_output=True)
    if set_wheel:
        assert result.returncode == 0
        assert calls.read_text().splitlines() == [
            "tool",
            "install",
            "--no-build",
            "--with",
            str(wheel),
            "https://github.com/nueces/sbx/releases/download/v1.0.0/sbx-1.0.0-py3-none-macosx_12_0_x86_64.whl",
        ]
    else:
        assert result.returncode != 0 and not calls.exists()


def test_release_rejects_dependency_wheel(tmp_path, monkeypatch):
    checker = load_script("check_wheel")
    expected = {f"sbx-1.0.0-py3-none-{target}.whl" for target in checker.TARGETS}
    for name in expected:
        (tmp_path / name).write_bytes(b"fixture")
    checked = []
    monkeypatch.setattr(checker, "check", checked.append)
    checker.check_release(tmp_path, "1.0.0")
    assert {path.name for path in checked} == expected
    (tmp_path / "cryptography-50.0.2.whl").touch()
    with pytest.raises(AssertionError, match="unexpected release assets"):
        checker.check_release(tmp_path, "1.0.0")


@pytest.mark.parametrize("failure", [None, "version", "source", "linkage", "missing-extension"])
def test_local_crypto_validation(tmp_path, monkeypatch, failure):
    checker = load_script("check_intel_cryptography")
    wheel = tmp_path / "cryptography-50.0.2-cp311-abi3-macosx_15_0_x86_64.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(
            "cryptography-50.0.2.dist-info/METADATA", "Name: cryptography\nVersion: 50.0.2\n"
        )
    package = tmp_path / "cryptography"
    package.mkdir()
    if failure != "missing-extension":
        (package / "_rust.abi3.so").touch()
    distribution = SimpleNamespace(
        version="49.0.0" if failure == "version" else "50.0.2",
        locate_file=lambda name: tmp_path / name,
        read_text=lambda name: json.dumps(
            {"url": "https://example.invalid" if failure == "source" else wheel.as_uri()}
        ),
    )
    monkeypatch.setattr(checker.importlib.metadata, "distribution", lambda name: distribution)

    def otool(argv, **kwargs):
        assert argv[:2] == ["/usr/bin/otool", "-L"]
        return (
            "/usr/local/opt/openssl@3/lib/libssl.3.dylib"
            if failure == "linkage"
            else "/usr/lib/libSystem.B.dylib"
        )

    monkeypatch.setattr(checker.subprocess, "check_output", otool)
    if failure is None:
        checker.check(wheel, "50.0.2")
    else:
        with pytest.raises(AssertionError):
            checker.check(wheel, "50.0.2")


def test_intel_recipe_matches_pin_and_does_not_publish_dependency():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())
    (requirement,) = [
        d for d in project["project"]["dependencies"] if d.startswith("cryptography==")
    ]
    guide = (ROOT / "docs/install-intel-macos.md").read_text()
    assert requirement in guide
    assert "--no-cache-dir --no-deps" in guide and "OPENSSL_STATIC=1" in guide
    workflow = (ROOT / ".github/workflows/build-wheels.yml").read_text()
    assert "path: dist/sbx-*.whl" in workflow
    assert "$RUNNER_TEMP/cryptography.XXXXXX" in workflow
    assert "continue-on-error" not in workflow
