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


@pytest.mark.parametrize("version", ["0.0.0", "0.3.0", "10.20.30"])
@pytest.mark.parametrize("install_format", ["git", "bare-wheels", "intel-wheels"])
def test_bump_webpage_version_updates_marked_versions(
    tmp_path: Path, version: str, install_format: str
) -> None:
    page = tmp_path / "index.html"
    page.write_text(
        "uv tool install git+https://github.com/nueces/sbx.git@"
        "<!-- sbx-release-version -->v0.2.0<!-- /sbx-release-version -->\n"
        "<strong>sbx</strong> "
        "<!-- sbx-release-version -->v0.2.0<!-- /sbx-release-version --><br />\n",
        encoding="utf-8",
    )

    if install_format != "git":
        commands = bump_webpage_version.commands("0.2.0")
        if install_format == "bare-wheels":
            commands = [
                command.replace(bump_webpage_version.INTEL_OPTIONS, "") for command in commands
            ]
        page.write_text(
            '\n<span class="prompt">$</span> '.join(commands)
            + "\n<!-- sbx-release-version -->v0.2.0<!-- /sbx-release-version -->"
        )
    bump_webpage_version.bump(version, page)

    text = page.read_text(encoding="utf-8")
    assert text.count(f"v{version}") == 4
    assert "v0.2.0" not in text
    assert text.count(bump_webpage_version.INTEL_NOTE) == 1
    assert all(command in text for command in bump_webpage_version.commands(version))
    bump_webpage_version.bump("0.4.0", page)
    assert version not in page.read_text()
    assert page.read_text().count(bump_webpage_version.INTEL_NOTE) == 1
    assert all(command in page.read_text() for command in bump_webpage_version.commands("0.4.0"))


@pytest.mark.parametrize(
    "version",
    ["1.2", "v1.2.3", "1.2.3-rc1", "01.2.3", "1.02.3", "1.2.03", "١.٢.٣", "1.2.3.dev0", "1.2.3\n"],
)
def test_bump_webpage_version_rejects_non_x_y_z(version: str, tmp_path: Path) -> None:
    page = tmp_path / "index.html"
    page.write_bytes(b"unchanged sentinel\n")
    with pytest.raises(SystemExit, match="leading zeros"):
        bump_webpage_version.bump(version, page)
    assert page.read_bytes() == b"unchanged sentinel\n"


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
