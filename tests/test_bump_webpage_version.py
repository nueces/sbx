import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "bump_webpage_version",
    Path(__file__).parents[1] / ".github" / "scripts" / "bump_webpage_version.py",
)
assert spec and spec.loader
bump_webpage_version = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bump_webpage_version)


def test_bump_webpage_version_updates_marked_versions(tmp_path: Path) -> None:
    page = tmp_path / "index.html"
    page.write_text(
        "uv tool install git+https://github.com/nueces/sbx.git@"
        "<!-- sbx-release-version -->v0.2.0<!-- /sbx-release-version -->\n"
        "<strong>sbx</strong> "
        "<!-- sbx-release-version -->v0.2.0<!-- /sbx-release-version --><br />\n",
        encoding="utf-8",
    )

    bump_webpage_version.bump("0.3.0", page)

    text = page.read_text(encoding="utf-8")
    assert text.count("v0.3.0") == 4
    assert "v0.2.0" not in text
    assert all(command in text for command in bump_webpage_version.commands("0.3.0"))
    bump_webpage_version.bump("0.4.0", page)
    assert "0.3.0" not in page.read_text()
    assert all(command in page.read_text() for command in bump_webpage_version.commands("0.4.0"))


@pytest.mark.parametrize("version", ["1.2", "v1.2.3", "1.2.3-rc1"])
def test_bump_webpage_version_rejects_non_x_y_z(version: str, tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        bump_webpage_version.bump(version, tmp_path / "index.html")


@pytest.mark.parametrize("bad", ["version", "duplicate", "order"])
def test_bump_webpage_version_rejects_malformed_wheels(tmp_path: Path, bad: str) -> None:
    commands = bump_webpage_version.commands("0.2.0")
    if bad == "version":
        commands[0] = commands[0].replace("sbx-0.2.0-", "sbx-0.1.0-")
    elif bad == "duplicate":
        commands.append(commands[0])
    else:
        commands.reverse()
    text = '\n<span class="prompt">$</span> '.join(commands)
    text += "\n<!-- sbx-release-version -->v0.2.0<!-- /sbx-release-version -->"
    page = tmp_path / "index.html"
    page.write_text(text)
    with pytest.raises(SystemExit):
        bump_webpage_version.bump("0.3.0", page)
    assert page.read_text() == text


def test_bump_webpage_version_requires_install_section(tmp_path: Path) -> None:
    page = tmp_path / "index.html"
    page.write_text(
        "<!-- sbx-release-version -->v0.2.0<!-- /sbx-release-version -->\n",
        encoding="utf-8",
    )

    with pytest.raises(SystemExit, match="expected three"):
        bump_webpage_version.bump("0.3.0", page)
