import subprocess
from pathlib import Path

import hatch_build
import pytest


@pytest.mark.parametrize("version", ["standard", "editable"])
@pytest.mark.parametrize(
    "system,arch,target,tag",
    [
        ("linux", "x86_64", "linux-amd64", "linux_x86_64"),
        ("darwin", "x86_64", "darwin-amd64", "macosx_12_0_x86_64"),
        ("darwin", "arm64", "darwin-arm64", "macosx_12_0_arm64"),
    ],
)
def test_wheel_hook_builds_and_includes_exact_assets(
    tmp_path, monkeypatch, version, system, arch, target, tag
):
    monkeypatch.setattr(hatch_build.sys, "platform", system)
    monkeypatch.setattr(hatch_build.platform, "machine", lambda: arch)
    calls = []
    monkeypatch.setattr(
        hatch_build.subprocess, "run", lambda *args, **kwargs: calls.append((args, kwargs))
    )
    hook = hatch_build.CustomBuildHook(str(tmp_path), {}, None, None, "dist", "wheel")
    data = {}
    hook.initialize(version, data)
    assert calls == [
        ((["bash", str(tmp_path / "gateway/scripts/build_release_artifacts.sh")],), {"check": True})
    ]
    assert data["pure_python"] is False and data["tag"] == f"py3-none-{tag}"
    included = data["force_include"]
    assert len(included) == 5
    assert f"sbx/gateway_runtime/bin/sbx-gateway-{target}" in included.values()
    assert all(Path(source).is_relative_to(tmp_path) for source in included)


def test_sdist_hook_does_not_run_go(tmp_path, monkeypatch):
    monkeypatch.setattr(
        hatch_build.subprocess, "run", lambda *args, **kwargs: pytest.fail("sdist compiled Go")
    )
    hook = hatch_build.CustomBuildHook(str(tmp_path), {}, None, None, "dist", "sdist")
    data = {}
    hook.initialize("standard", data)
    assert data == {}


def test_wheel_hook_propagates_build_failure(tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        raise subprocess.CalledProcessError(1, args[0])

    monkeypatch.setattr(hatch_build.subprocess, "run", fail)
    hook = hatch_build.CustomBuildHook(str(tmp_path), {}, None, None, "dist", "wheel")
    with pytest.raises(subprocess.CalledProcessError):
        hook.initialize("standard", {})


def test_wheel_hook_rejects_unsupported_host(tmp_path, monkeypatch):
    monkeypatch.setattr(hatch_build.platform, "machine", lambda: "aarch64")
    hook = hatch_build.CustomBuildHook(str(tmp_path), {}, None, None, "dist", "wheel")
    with pytest.raises(RuntimeError, match="unsupported gateway build host"):
        hook.initialize("standard", {})
