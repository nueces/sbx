import importlib.util
import re
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "bump_version", Path(__file__).parents[1] / ".github" / "scripts" / "bump_version.py"
)
assert spec and spec.loader
bump_version = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bump_version)


@pytest.mark.parametrize("version", ["0.0.0", "1.2.3", "10.20.30", "1.2.4.dev0", "1.2.4.dev10"])
@pytest.mark.parametrize("actual_readme", [False, True])
def test_bump_version_updates_project_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: str, actual_readme: bool
) -> None:
    (tmp_path / "src/sbx").mkdir(parents=True)
    (tmp_path / "pyproject.toml").write_text('name = "sbx"\nversion = "0.1.0"\n', encoding="utf-8")
    (tmp_path / "src/sbx/__init__.py").write_text('__version__ = "0.1.0"\n', encoding="utf-8")
    (tmp_path / "uv.lock").write_text(
        'name = "other"\nversion = "9.9.9"\n\nname = "sbx"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )
    original_readme = (
        (Path(__file__).parents[1] / "README.md").read_text()
        if actual_readme
        else "uv tool install git+https://github.com/nueces/sbx.git@v0.1.0\n"
    )
    old_tag = re.search(r"git\+https://github.com/nueces/sbx.git@v([^\s]+)", original_readme)[1]
    (tmp_path / "README.md").write_text(original_readme, encoding="utf-8")
    monkeypatch.setattr(bump_version, "ROOT", tmp_path)

    bump_version.bump(version)

    assert f'version = "{version}"' in (tmp_path / "pyproject.toml").read_text(encoding="utf-8")
    assert f'__version__ = "{version}"' in (tmp_path / "src/sbx/__init__.py").read_text(
        encoding="utf-8"
    )
    lock = (tmp_path / "uv.lock").read_text(encoding="utf-8")
    assert 'name = "other"\nversion = "9.9.9"' in lock
    assert f'name = "sbx"\nversion = "{version}"' in lock
    readme = (tmp_path / "README.md").read_text(encoding="utf-8")
    if ".dev" in version:
        assert readme == original_readme
    else:
        old = f"uv tool install git+https://github.com/nueces/sbx.git@v{old_tag}"
        assert readme == original_readme.replace(old, bump_version.release_install(version), 1)
        assert bump_version.update_install(readme, "2.0.0").count("sbx-2.0.0-py3-none-") == 3


@pytest.mark.parametrize(
    "version",
    [
        "1.2",
        "v1.2.3",
        "1.2.3-rc1",
        "01.2.3",
        "1.02.3",
        "1.2.03",
        "١.٢.٣",
        "1.2.3.dev01",
        "1.2.3.dev١",
        "1.2.3\n",
    ],
)
def test_bump_version_rejects_bad_versions(
    version: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(bump_version, "ROOT", tmp_path)
    files = [
        tmp_path / name
        for name in ("README.md", "pyproject.toml", "src/sbx/__init__.py", "uv.lock")
    ]
    for path in files:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"unchanged sentinel\n")
    with pytest.raises(SystemExit, match="leading zeros"):
        bump_version.bump(version)
    assert all(path.read_bytes() == b"unchanged sentinel\n" for path in files)
