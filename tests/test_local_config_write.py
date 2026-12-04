import tomllib
from types import SimpleNamespace

import pytest

from sbx import cli, guest_setup, vm_metadata


@pytest.fixture
def local_project(tmp_path, monkeypatch):
    parent = tmp_path / "parent"
    child = parent / "child"
    child.mkdir(parents=True)
    source = parent / ".sbx.toml"
    source.write_text(
        '[sbx]\nname="parent-vm"\nproject_path="."\nrun_user="agent"\n'
        'mount=[".:/workspace"]\nmemory=2048\nstop_on_exit=false\nruntime_install=[]\n'
    )
    monkeypatch.chdir(child)
    monkeypatch.setattr(cli, "DEFAULT_CONFIG_PATHS", ())
    monkeypatch.setattr(vm_metadata, "SBX_VMS_DIR", tmp_path / "metadata")
    monkeypatch.setattr(guest_setup, "host_git_config", lambda *args: None)
    monkeypatch.setattr(guest_setup, "host_username", lambda: "agent")
    monkeypatch.setattr(guest_setup, "credential_free_env", lambda *args, **kwargs: {})
    monkeypatch.setattr(guest_setup, "sync_network_credentials", lambda *args, **kwargs: None)
    statuses, calls, creations, updates = {}, [], [], []
    monkeypatch.setattr(cli, "_get_existing_vm_status", lambda name: statuses.get(name))
    monkeypatch.setattr(cli, "_warn_running_mount_drift", lambda *a, **kw: None)

    def create(agent, **kwargs):
        calls.append("create")
        name = kwargs["vm_name"]
        kwargs["before_provision"](name)
        statuses[name] = "running"
        creations.append(kwargs)
        return SimpleNamespace(vm_id=name, close=lambda: None)

    def post(**kwargs):
        calls.append("post")
        vm_metadata.mark_provisioned(kwargs["vm_name"])
        return 0

    def delete(name, **kwargs):
        calls.append("delete")
        statuses.pop(name, None)
        vm_metadata.remove_vm(name)
        return 0

    monkeypatch.setattr(cli.smolvm_preset, "create_preset", create)
    monkeypatch.setattr(cli, "_post_start_actions", post)
    monkeypatch.setattr(cli, "_delete_vm", delete)
    monkeypatch.setattr(
        cli, "_start_existing_vm_if_needed", lambda *a, **kw: calls.append("start") or 0
    )
    monkeypatch.setattr(cli, "_sync_existing_vm_start_config", lambda *a, **kw: updates.append(a))
    return SimpleNamespace(
        parent=parent,
        child=child,
        source=source,
        statuses=statuses,
        calls=calls,
        creations=creations,
        updates=updates,
    )


@pytest.mark.parametrize("action", ["run", "create", "recreate"])
@pytest.mark.parametrize("explicit_source", [False, True])
def test_new_local_project_identity_is_used_from_first_invocation(
    local_project, action, explicit_source
):
    project = local_project
    original = project.source.read_text()
    prefix = ["--config", str(project.source)] if explicit_source else []
    flags = ["--force"] if action == "recreate" else []
    assert cli.main([*prefix, action, "local-vm", "--write-config", "--no-attach", *flags]) == 0
    local = project.child / ".sbx.toml"
    recorded = vm_metadata.load_vm("local-vm")
    assert recorded["project_root"] == str(project.child)
    assert recorded["config_path"] == str(local)
    assert local.is_file()
    assert project.source.read_text() == original
    config = cli.load_config()
    assert config["sbx"]["name"] == "local-vm"
    assert config["sbx"]["project_path"] == str(project.parent)
    assert config["sbx"]["mount"] == [f"{project.parent}:/workspace"]
    assert config["sbx"]["memory"] == 2048
    assert config["sbx"]["runtime_install"] == []
    assert config["sbx"]["stop_on_exit"] is False
    assert cli.main(["run", "--no-attach"]) == 0
    assert vm_metadata.load_vm("local-vm")["project_root"] == str(project.child)
    assert len(project.creations) == 1


@pytest.mark.parametrize("action", ["run", "create", "recreate"])
@pytest.mark.parametrize("explicit_name", [False, True])
def test_ancestor_vm_conflict_is_rejected_before_side_effects(
    local_project, action, explicit_name, capsys
):
    project = local_project
    identity = {"project_root": str(project.parent), "config_path": str(project.source)}
    vm_metadata.claim_vm("parent-vm", identity, "agent", created=True)
    before = vm_metadata.load_vm("parent-vm")
    project.statuses["parent-vm"] = "running"
    flags = ["parent-vm"] if explicit_name else []
    arguments = [action, *flags, "--write-config"]
    if action == "recreate":
        arguments.append("--force")
    assert cli.main(arguments) == 2
    assert project.calls == []
    assert not (project.child / ".sbx.toml").exists()
    assert vm_metadata.load_vm("parent-vm") == before
    assert "different VM name" in capsys.readouterr().err
    assert cli._project_identity(SimpleNamespace(config=None), cli.load_config()) == identity


def test_cli_values_override_inherited_defaults_in_new_local_file(local_project):
    project = local_project
    assert (
        cli.main(
            [
                "run",
                "local-vm",
                "--write-config",
                "--no-attach",
                "--memory",
                "4096",
                "--project-path",
                ".",
                "--mount",
                ".:/local",
                "--env",
                "SBX_TEST_ABSENT",
            ]
        )
        == 0
    )
    config = cli.load_config()["sbx"]
    assert config["memory"] == 4096
    assert config["project_path"] == str(project.child)
    assert config["mount"] == [f"{project.child}:/local"]
    assert config["env"] == ["SBX_TEST_ABSENT"]


@pytest.mark.parametrize("action", ["create", "recreate"])
def test_headless_creation_does_not_persist_auth_suppression(local_project, monkeypatch, action):
    project = local_project
    project.source.unlink()
    flags = ["--force", "--write-config"] if action == "recreate" else []
    assert cli.main([action, "local-vm", *flags]) == 0
    assert "auth_port" not in cli.load_config()["sbx"]

    forwarded = []
    monkeypatch.setattr(
        cli.network,
        "expose_auth_ports",
        lambda name, ports, **kwargs: forwarded.append((name, ports)) or (0, []),
    )
    assert cli.main(["network", "auth-port"]) == 0
    assert forwarded == [("local-vm", [(1455, 1455), (53692, 53692)])]


@pytest.mark.parametrize("action", ["create", "recreate"])
@pytest.mark.parametrize(
    "policy,ports",
    [
        ("auto", [(1455, 1455), (53692, 53692)]),
        ("openai", [(1455, 1455)]),
        ("anthropic", [(53692, 53692)]),
        ("both", [(1455, 1455), (53692, 53692)]),
    ],
)
def test_headless_write_config_preserves_inherited_auth_policy(
    local_project,
    monkeypatch,
    action,
    policy,
    ports,
):
    project = local_project
    original = project.source.read_text() + "auth_port=" + cli._toml_value(policy) + "\n"
    project.source.write_text(original)
    flags = ["--force"] if action == "recreate" else []
    assert cli.main([action, "local-vm", "--write-config", *flags]) == 0
    assert cli.load_config()["sbx"]["auth_port"] == policy
    assert project.source.read_text() == original

    forwarded = []
    monkeypatch.setattr(
        cli.network,
        "expose_auth_ports",
        lambda name, ports, **kwargs: forwarded.append((name, ports)) or (0, []),
    )
    assert cli.main(["network", "auth-port"]) == 0
    assert forwarded == [("local-vm", ports)]


@pytest.mark.parametrize("action", ["run", "network"])
@pytest.mark.parametrize(
    "invalid,profile,ports",
    [
        (False, "both", [(1455, 1455), (53692, 53692)]),
        (True, "none", []),
    ],
)
def test_explicit_cli_profile_overrides_invalid_config_without_rewriting(
    local_project,
    monkeypatch,
    action,
    invalid,
    profile,
    ports,
):
    project = local_project
    original = project.source.read_text() + "auth_port=" + cli._toml_value(invalid) + "\n"
    project.source.write_text(original)
    forwarded = []
    monkeypatch.setattr(
        cli.network,
        "expose_auth_ports",
        lambda name, ports, **kwargs: forwarded.append(ports) or (0, []),
    )
    command = ["run", "local-vm", "--no-attach"] if action == "run" else ["network", "auth-port"]
    assert cli.main([*command, f"--auth-port={profile}"]) == 0
    if action == "network":
        assert forwarded == [ports]
    assert project.source.read_text() == original
    assert not (project.child / ".sbx.toml").exists()


def test_existing_local_config_symlink_keeps_canonical_identity(local_project):
    project = local_project
    (project.child / ".sbx.toml").symlink_to(project.source)
    args = SimpleNamespace(config=None, write_config=True, name="parent-vm")
    assert cli._project_identity(args, cli.load_config()) == {
        "project_root": str(project.parent),
        "config_path": str(project.source),
    }


def test_existing_local_config_still_adds_only_missing_values(local_project):
    project = local_project
    local = project.child / ".sbx.toml"
    local.write_text('[sbx]\nname="local-vm"\nmemory=1024\n')
    assert (
        cli.main(["create", "local-vm", "--write-config", "--memory", "4096", "--cpus", "2"]) == 0
    )
    assert cli.load_config()["sbx"]["memory"] == 1024
    assert cli.load_config()["sbx"]["cpus"] == 2
    assert vm_metadata.load_vm("local-vm")["config_path"] == str(local)


@pytest.mark.parametrize("action", ["run", "create", "recreate"])
def test_inherited_env_entries_are_used_but_not_saved(local_project, monkeypatch, action):
    project = local_project
    monkeypatch.setenv("SOURCE", "RESOLVED_SECRET_SENTINEL")
    original = project.source.read_text() + 'env=["TOKEN=${SOURCE}"]\n'
    project.source.write_text(original)
    flags = ["--force"] if action == "recreate" else []
    assert cli.main([action, "local-vm", "--write-config", "--no-attach", *flags]) == 0
    local = project.child / ".sbx.toml"
    assert "env" not in cli.load_config()["sbx"]
    assert "RESOLVED_SECRET_SENTINEL" not in local.read_text()
    assert project.source.read_text() == original
    assert project.creations[0]["env_values"]["TOKEN"] == "RESOLVED_SECRET_SENTINEL"


@pytest.mark.parametrize("reset_at", [None, "child", "parent", "override", "override-existing"])
def test_write_config_saves_cli_environment_names_without_overwriting_reset(
    local_project, monkeypatch, tmp_path, reset_at
):
    user = tmp_path / "user.toml"
    user.write_text('[sbx]\nenv=["TOKEN=${SOURCE}"]\n')
    monkeypatch.setattr(cli, "DEFAULT_CONFIG_PATHS", (user,))
    monkeypatch.setenv("SOURCE", "RESOLVED_SECRET_SENTINEL")
    local = local_project.child / ".sbx.toml"
    config_args = []
    if reset_at == "child":
        local.write_text("[sbx]\nenv=[]\n")
    elif reset_at == "parent":
        source = local_project.source
        source.write_text(source.read_text() + "env=[]\n")
    elif reset_at in {"override", "override-existing"}:
        if reset_at == "override-existing":
            local.write_text('[sbx]\nname="local-vm"\n')
        override = tmp_path / "override.toml"
        override.write_text("[sbx]\nenv=[]\n")
        config_args = ["--config", str(override)]
    monkeypatch.setenv("APP_MODE", "development")
    assert (
        cli.main(
            [
                *config_args,
                "run",
                "local-vm",
                "--write-config",
                "--no-attach",
                "--env",
                "SOURCE",
                "--env",
                "APP_MODE",
                "--env",
                "SOURCE",
            ]
        )
        == 0
    )
    assert list(local_project.creations[0]["env_values"].items()) == [
        ("SOURCE", "RESOLVED_SECRET_SENTINEL"),
        ("APP_MODE", "development"),
    ]
    text = local.read_text()
    assert "RESOLVED_SECRET_SENTINEL" not in text
    assert tomllib.loads(text)["sbx"]["env"] == ([] if reset_at else ["SOURCE", "APP_MODE"])
    assert cli.load_config()["sbx"]["env"] == (
        [] if reset_at else ["TOKEN=${SOURCE}", "SOURCE", "APP_MODE"]
    )


@pytest.mark.parametrize("override", ["TOKEN=", "TOKEN=${UNSET_TOKEN_SOURCE}"])
def test_child_config_cannot_drop_protective_environment_override(
    local_project, monkeypatch, tmp_path, capsys, override
):
    user = tmp_path / "user.toml"
    user.write_text('[sbx]\nenv=["TOKEN"]\n')
    monkeypatch.setattr(cli, "DEFAULT_CONFIG_PATHS", (user,))
    monkeypatch.setenv("TOKEN", "do-not-forward")
    monkeypatch.delenv("UNSET_TOKEN_SOURCE", raising=False)
    source = local_project.source
    source.write_text(source.read_text() + f'env=["{override}"]\n')
    assert cli.main(["run", "local-vm", "--write-config", "--no-attach"]) == 2
    assert "declare the intended [sbx].env" in capsys.readouterr().err
    assert not (local_project.child / ".sbx.toml").exists()
    assert local_project.calls == []


def test_write_config_allows_restored_user_environment_default(
    local_project, monkeypatch, tmp_path
):
    user = tmp_path / "user.toml"
    user.write_text('[sbx]\nenv=["TOKEN"]\n')
    monkeypatch.setattr(cli, "DEFAULT_CONFIG_PATHS", (user,))
    monkeypatch.setenv("TOKEN", "user-value")
    source = local_project.source
    source.write_text(source.read_text() + 'env=["TOKEN="]\n')
    override = tmp_path / "override.toml"
    override.write_text('[sbx]\nenv=["TOKEN"]\n')

    assert (
        cli.main(["--config", str(override), "run", "local-vm", "--write-config", "--no-attach"])
        == 0
    )
    assert local_project.creations[0]["env_values"] == {"TOKEN": "user-value"}
    saved = tomllib.loads((local_project.child / ".sbx.toml").read_text())
    assert "env" not in saved["sbx"]
    assert cli.load_config()["sbx"]["env"] == ["TOKEN"]


def test_write_config_requires_cli_environment_to_preserve_all_parent_overrides(
    local_project, monkeypatch, tmp_path, capsys
):
    user = tmp_path / "user.toml"
    user.write_text('[sbx]\nenv=["TOKEN=${PRIVATE_TOKEN}", "KEY=${PRIVATE_KEY}"]\n')
    monkeypatch.setattr(cli, "DEFAULT_CONFIG_PATHS", (user,))
    monkeypatch.setenv("PRIVATE_TOKEN", "do-not-forward-token")
    monkeypatch.setenv("PRIVATE_KEY", "do-not-forward-key")
    monkeypatch.delenv("TOKEN", raising=False)
    monkeypatch.delenv("KEY", raising=False)
    source = local_project.source
    source.write_text(source.read_text() + 'env=["TOKEN", "KEY"]\n')
    local = local_project.child / ".sbx.toml"
    args = ["run", "local-vm", "--write-config", "--no-attach", "--env", "TOKEN"]

    assert cli.main(args) == 2
    assert "declare the intended [sbx].env" in capsys.readouterr().err
    assert not local.exists()
    assert local_project.calls == []

    assert cli.main([*args, "--env", "KEY"]) == 0
    assert local_project.creations[0]["env_values"] == {"TOKEN": None, "KEY": None}
    assert tomllib.loads(local.read_text())["sbx"]["env"] == ["TOKEN", "KEY"]
    assert cli._resolve_env_selection(cli.load_config()["sbx"]) == {"TOKEN": None, "KEY": None}


def test_write_config_preserves_parent_reset_without_cli_environment(
    local_project, monkeypatch, tmp_path
):
    user = tmp_path / "user.toml"
    user.write_text('[sbx]\nenv=["TOKEN"]\n')
    monkeypatch.setattr(cli, "DEFAULT_CONFIG_PATHS", (user,))
    monkeypatch.setenv("TOKEN", "do-not-forward")
    source = local_project.source
    source.write_text(source.read_text() + "env=[]\n")

    assert cli.main(["run", "local-vm", "--write-config", "--no-attach"]) == 0
    assert local_project.creations[0]["env_values"] == {}
    saved = tomllib.loads((local_project.child / ".sbx.toml").read_text())
    assert saved["sbx"]["env"] == []
    assert cli.load_config()["sbx"]["env"] == []
