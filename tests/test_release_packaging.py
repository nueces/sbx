import importlib.util
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / f".github/scripts/{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    "text",
    [
        "",
        "uv tool install git+https://github.com/nueces/sbx.git@vBAD",
        "\n".join(["uv tool install git+https://github.com/nueces/sbx.git@v1.0.0"] * 2),
    ],
)
def test_install_migration_rejects_bad_sections(text):
    with pytest.raises(SystemExit):
        load_script("bump_version").update_install(text, "2.0.0")


def test_install_migration_rejects_mixed_wheels():
    bump = load_script("bump_version")
    text = bump.release_install("1.0.0").replace("sbx-1.0.0-", "sbx-2.0.0-", 1)
    with pytest.raises(SystemExit, match="mixed-version"):
        bump.update_install(text, "3.0.0")


@pytest.mark.parametrize(
    "version",
    ["1.2", "v1.2.3", "1.2.3-rc1", "01.2.3", "1.02.3", "1.2.03", "١.٢.٣", "1.2.3.dev0", "1.2.3\n"],
)
def test_release_validator_rejects_bad_version_before_git(version, monkeypatch):
    validator = load_script("validate_release")
    monkeypatch.setattr(
        validator.subprocess,
        "check_output",
        lambda *args, **kwargs: pytest.fail("Git must not run"),
    )
    with pytest.raises(SystemExit, match="leading zeros"):
        validator.validate("unused-base", "unused-head", version)


def test_release_validator_rejects_unrelated_changes(tmp_path, monkeypatch):
    bump = load_script("bump_version")
    validator = load_script("validate_release")
    monkeypatch.setattr(bump, "ROOT", tmp_path)
    monkeypatch.setattr(validator, "ROOT", tmp_path)
    (tmp_path / ".github/scripts").mkdir(parents=True)
    shutil.copyfile(
        ROOT / ".github/scripts/bump_version.py", tmp_path / ".github/scripts/bump_version.py"
    )
    (tmp_path / "src/sbx").mkdir(parents=True)
    (tmp_path / "src/sbx/__init__.py").write_text('__version__ = "1.0.0.dev0"\n')
    (tmp_path / "pyproject.toml").write_text('version = "1.0.0.dev0"\n')
    (tmp_path / "uv.lock").write_text('name = "sbx"\nversion = "1.0.0.dev0"\n')
    (tmp_path / "README.md").write_text(
        "uv tool install git+https://github.com/nueces/sbx.git@v0.9.0\n"
    )

    def git(*args):
        return subprocess.check_output(
            ["git", "-C", str(tmp_path), *args], stderr=subprocess.STDOUT
        )

    git("init")
    git("add", ".")
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-m",
        "fixture",
    )
    bump.bump("1.0.0")
    git("add", ".")
    validator.validate("HEAD", "--staged", "1.0.0")
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-m",
        "release fixture",
    )
    validator.validate("HEAD^", "HEAD", "1.0.0")
    (tmp_path / "README.md").chmod(0o755)
    git("add", ".")
    with pytest.raises(SystemExit, match="file modes"):
        validator.validate("HEAD^", "--staged", "1.0.0")
    (tmp_path / "README.md").chmod(0o644)
    git("add", ".")
    with (tmp_path / "README.md").open("a") as output:
        output.write("unrelated change\n")
    git("add", ".")
    with pytest.raises(SystemExit, match="unexpected release changes"):
        validator.validate("HEAD^", "--staged", "1.0.0")
    (tmp_path / "extra").touch()
    git("add", ".")
    with pytest.raises(SystemExit, match="exactly"):
        validator.validate("HEAD^", "--staged", "1.0.0")


def test_check_wheel_rejects_foreign_worker(tmp_path):
    checker = load_script("check_wheel")
    wheel = tmp_path / "sbx-1.0.0-py3-none-linux_x86_64.whl"
    with zipfile.ZipFile(wheel, "w") as output:
        worker = zipfile.ZipInfo("sbx/gateway_runtime/bin/sbx-gateway-linux-amd64")
        worker.external_attr = 0o100555 << 16
        output.writestr(worker, b"fixture worker")
        for name in ("launch.py", "hardening.py", "sbx_gateway_mediator.py", "sbx_gateway_web.py"):
            output.writestr(f"sbx/gateway_runtime/mediator/{name}", b"# fixture mediator\n")
        output.writestr(
            "sbx-1.0.0.dist-info/WHEEL",
            "Wheel-Version: 1.0\nRoot-Is-Purelib: false\nTag: py3-none-linux_x86_64\n",
        )
    checker.check(wheel)
    with zipfile.ZipFile(wheel, "a") as output:
        output.writestr("sbx/gateway_runtime/bin/sbx-gateway-darwin-arm64", b"wrong host")
    with pytest.raises(AssertionError):
        checker.check(wheel)
