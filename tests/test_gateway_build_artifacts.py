import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.fixture
def build_tree(tmp_path):
    source = Path(__file__).resolve().parents[1]
    script = tmp_path / "gateway/scripts/build_release_artifacts.sh"
    script.parent.mkdir(parents=True)
    shutil.copyfile(source / "gateway/scripts/build_release_artifacts.sh", script)
    (tmp_path / "gateway/go.mod").write_text("module fixture\n\ngo 1.26.5\n")
    mediator = tmp_path / "gateway/mediator"
    mediator.mkdir()
    for name in ("launch.py", "hardening.py", "sbx_gateway_mediator.py", "sbx_gateway_web.py"):
        (mediator / name).write_text(f"# {name}\n")
    tools = tmp_path / "tools"
    tools.mkdir()
    go = tools / "go"
    go.write_text(
        f"#!{sys.executable}\n"
        "import json, os, pathlib, sys\n"
        "args = sys.argv[1:]\n"
        "pathlib.Path(os.environ['GO_CALLS']).write_text(json.dumps({'args': args, 'env': "
        "{name: os.environ[name] for name in ('CGO_ENABLED','GOOS','GOARCH','GOTOOLCHAIN')}}))\n"
        "pathlib.Path(args[args.index('-o') + 1]).write_bytes(b'new worker')\n"
        "sys.exit(int(os.environ.get('GO_EXIT', '0')))\n"
    )
    go.chmod(0o755)
    uname = tools / "uname"
    uname.write_text('#!/bin/sh\ncase "$1" in -s) echo "$TEST_OS";; -m) echo "$TEST_ARCH";; esac\n')
    uname.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{tools}:{os.environ['PATH']}",
        "GO": str(go),
        "GO_CALLS": str(tmp_path / "calls.json"),
        "TEST_OS": "Linux",
        "TEST_ARCH": "x86_64",
        "GOTOOLCHAIN": "auto",
        "GOOS": "windows",
        "GOARCH": "386",
    }
    return tmp_path, script, env


@pytest.mark.parametrize(
    "system,arch,target",
    [
        ("Linux", "x86_64", "linux-amd64"),
        ("Darwin", "x86_64", "darwin-amd64"),
        ("Darwin", "arm64", "darwin-arm64"),
    ],
)
def test_native_build_and_mediator_assets(build_tree, system, arch, target):
    root, script, env = build_tree
    subprocess.run(
        ["bash", str(script)], env={**env, "TEST_OS": system, "TEST_ARCH": arch}, check=True
    )
    call = json.loads((root / "calls.json").read_text())
    assert call["env"] == dict(
        zip(
            ("CGO_ENABLED", "GOOS", "GOARCH", "GOTOOLCHAIN"),
            ("0", *target.split("-"), "local"),
            strict=True,
        )
    )
    assert "-trimpath" in call["args"] and "-buildvcs=false" in call["args"]
    assert "-ldflags=-s -w" in call["args"]
    output = root / "src/sbx/gateway_runtime"
    worker = output / "bin" / f"sbx-gateway-{target}"
    assert worker.read_bytes() == b"new worker"
    assert worker.stat().st_mode & 0o777 == 0o555
    assert list((output / "bin").iterdir()) == [worker]
    for asset in (root / "gateway/mediator").iterdir():
        assert (output / "mediator" / asset.name).read_bytes() == asset.read_bytes()


def test_compiler_failure_preserves_worker(build_tree):
    root, script, env = build_tree
    worker = root / "src/sbx/gateway_runtime/bin/sbx-gateway-linux-amd64"
    worker.parent.mkdir(parents=True)
    worker.write_bytes(b"old worker")
    worker.chmod(0o555)
    result = subprocess.run(["bash", str(script)], env={**env, "GO_EXIT": "1"}, capture_output=True)
    assert result.returncode != 0
    assert worker.read_bytes() == b"old worker"
    assert list(worker.parent.iterdir()) == [worker]


@pytest.mark.parametrize(
    "override,error",
    [
        ({"GO": "/missing/go"}, "requires Go 1.26.5"),
        ({"TEST_ARCH": "aarch64"}, "unsupported gateway build host"),
    ],
)
def test_build_prerequisites_fail_clearly(build_tree, override, error):
    root, script, env = build_tree
    result = subprocess.run(
        ["bash", str(script)], env={**env, **override}, capture_output=True, text=True
    )
    assert result.returncode != 0 and error in result.stderr
    assert not (root / "calls.json").exists()
