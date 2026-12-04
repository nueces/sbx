import argparse
import json
import os
import platform
import signal
import sqlite3
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Mapping, Sequence
from contextlib import ExitStack, suppress
from dataclasses import replace
from pathlib import Path
from typing import Any

import smolvm
import smolvm.utils
from smolvm.exceptions import OperationTimeoutError

import sbx.image.ls
import sbx.network as network
import sbx.smolvm_compat  # patches smolvm limits on import; keep before VM config use
from sbx import (
    __version__,
    auth_ports,
    bootstrap,
    doctor,
    gateway,
    gateway_ca,
    guest_setup,
    lifecycle_warnings,
    runtime,
    session_state,
    smolvm_network,
    smolvm_preset,
    vm_metadata,
    vm_state,
)
from sbx.completion import SUPPORTED_SHELLS, completion_script
from sbx.constants import (
    DEFAULT_BACKEND,
    DEFAULT_BOOT_TIMEOUT,
    SMOLVM_DB_PATH,
)
from sbx.image import build_debian
from sbx.runtime import ConfigError

AGENTS = ("pi", "claude", "codex", "opencode")
RUNTIME_INSTALLERS = ("pi", "specify", "claude", "opencode", "codex")
MIB = 1024 * 1024
LAUNCH_COMMANDS = {agent: agent for agent in AGENTS}
DEFAULT_CONFIG_PATHS = (Path.home() / ".config" / "sbx" / "config.toml",)


class ProjectConfig(dict):
    project_config: Path | None = None
    project_env_reset: bool = False
    project_env_overrides_defaults: bool = False


def _find_project_config() -> Path | None:
    cwd = Path.cwd().resolve()
    for directory in (cwd, *cwd.parents):
        candidate = directory / ".sbx.toml"
        try:
            if candidate.exists() or candidate.is_symlink():
                return candidate.resolve(strict=False)
        except OSError as exc:
            raise ConfigError(f"{candidate}: {exc}") from exc
    return None


def _deep_merge(base: dict[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, Mapping) and isinstance(merged.get(key), Mapping):
            merged[key] = _deep_merge(dict(merged[key]), value)
        else:
            merged[key] = value
    return merged


def _read_toml(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: invalid TOML: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: expected a TOML table")
    return data


def load_config(explicit_path: str | None = None) -> ProjectConfig:
    """Load sbx config.

    Precedence, lowest to highest:
      1. default config path: ~/.config/sbx/config.toml
      2. nearest ancestor .sbx.toml
      3. --config PATH, when provided
      4. CLI flags, applied separately by each command
    """
    nearest_project = project_config = _find_project_config()
    paths = [path for path in DEFAULT_CONFIG_PATHS if path.exists()]
    if project_config is not None:
        paths.append(project_config)
    if explicit_path:
        explicit = Path(explicit_path).expanduser()
        if not explicit.exists():
            raise ConfigError(f"{explicit}: config file does not exist")
        project_config = explicit.resolve()
        paths.append(explicit)

    config = ProjectConfig()
    config.project_config = project_config
    user_env: dict[str, str] = {}
    for path in paths:
        path = path.expanduser().resolve(strict=False)
        runtime.debug(f"loading config: {path}")
        layer = _read_toml(path)
        sbx = _section(layer, "sbx")
        if "env" in sbx:
            try:
                entries = _list_value(sbx["env"], key="[sbx].env")
                guest_setup.validate_env_entries(entries)
            except ConfigError as exc:
                raise ConfigError(f"{path}: {exc}") from None
            if path in (nearest_project, project_config):
                if not entries:
                    config.project_env_reset = True
                for entry in entries:
                    destination = entry.partition("=")[0]
                    if destination in user_env and entry != user_env[destination]:
                        config.project_env_overrides_defaults = True
            else:
                if not entries:
                    user_env.clear()
                user_env.update((entry.partition("=")[0], entry) for entry in entries)
            if entries:
                inherited = _sbx_config(config).get("env", [])
                by_destination = {entry.partition("=")[0]: entry for entry in inherited}
                by_destination.update((entry.partition("=")[0], entry) for entry in entries)
                entries = list(by_destination.values())
            sbx["env"] = entries
        # Normalize each layer before merging so inherited paths keep their own base.
        for key in ("project_path", "image"):
            if sbx.get(key) is not None:
                sbx[key] = _config_path(str(sbx[key]), path.parent)
        if sbx.get("mount") is not None:
            mounts = []
            for mount in _list_value(sbx["mount"], key="[sbx].mount"):
                host, separator, guest = mount.rpartition(":")
                if separator:
                    mounts.append(f"{_config_path(host, path.parent)}:{guest}")
                else:
                    mounts.append(_config_path(mount, path.parent))
            sbx["mount"] = mounts
        config.update(_deep_merge(config, layer))
    return config


def _config_path(value: str, base: Path) -> str:
    path = Path(value).expanduser()
    return str((path if path.is_absolute() else base / path).resolve(strict=False))


def _section(config: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    value = config.get(name, {})
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ConfigError(f"[{name}] must be a TOML table")
    return value


def _cfg(config: Mapping[str, Any], section: str, key: str, default: Any = None) -> Any:
    return _section(config, section).get(key, default)


def _sbx_config(config: Mapping[str, Any]) -> Mapping[str, Any]:
    return _section(config, "sbx")


def _cfg_agent(config: Mapping[str, Any]) -> str:
    agent = _sbx_config(config).get("agent", "pi")
    if agent not in AGENTS:
        raise ConfigError(f"[sbx].agent must be one of: {', '.join(AGENTS)}")
    return str(agent)


def _list_value(value: Any, *, key: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return value
    raise ConfigError(f"{key} must be a string or an array of strings")


def _resolve_env_selection(
    sbx_cfg: Mapping[str, Any], cli_names: list[str] | None = None
) -> dict[str, str | None]:
    entries = (
        cli_names if cli_names is not None else _list_value(sbx_cfg.get("env"), key="[sbx].env")
    )
    return guest_setup.resolve_env_entries(entries)


def _runtime_install(args: argparse.Namespace, config: Mapping[str, Any]) -> list[str]:
    cli_value = getattr(args, "runtime_install", None)
    value = cli_value if cli_value is not None else _sbx_config(config).get("runtime_install", [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigError("[sbx].runtime_install must be an array of strings")
    if len(value) != len(set(value)):
        raise ConfigError("runtime_install must not contain duplicates")
    unknown = [item for item in value if item not in RUNTIME_INSTALLERS]
    if unknown:
        raise ConfigError(
            f"unsupported runtime installer(s): {', '.join(unknown)}; "
            f"supported: {', '.join(RUNTIME_INSTALLERS)}"
        )
    return list(value)


def _install_timeout(value: Any) -> int:
    try:
        timeout = int(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError("[sbx].install_timeout must be a positive integer") from exc
    if timeout <= 0:
        raise ConfigError("[sbx].install_timeout must be a positive integer")
    return timeout


def _resolve_project_path(path_value: str) -> Path:
    path = Path(path_value).expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path
    return path.resolve(strict=False)


def _project_identity(args: argparse.Namespace, config: Mapping[str, Any]) -> dict[str, str]:
    explicit = getattr(args, "config", None)
    local_write = bool(getattr(args, "write_config", False))
    if local_write:
        local_config = _project_config_path()
        if (
            not local_config.exists()
            and getattr(config, "project_env_overrides_defaults", False)
            and not getattr(config, "project_env_reset", False)
        ):
            raise ConfigError(
                "writing a new .sbx.toml would drop environment overrides and re-enable user "
                "defaults; declare the intended [sbx].env selection in the child file first"
            )
        config_path = local_config.resolve(strict=False)
        root = config_path.parent
        name = getattr(args, "name", None) or _cfg(config, "sbx", "name")
        saved = vm_metadata.load_vm(str(name)) if name else None
        if saved and saved.get("project_root") != str(root):
            raise ConfigError(
                f"VM {name!r} belongs to {saved.get('project_root')}; choose a different VM name "
                f"for the local project or invoke from {saved.get('project_root')}"
            )
    elif explicit:
        config_path = Path(str(explicit)).expanduser().resolve(strict=False)
        root = config_path.parent
    elif (selected := getattr(config, "project_config", None)) is not None:
        config_path = selected.resolve(strict=False)
        root = config_path.parent
    else:
        project_path = _cfg(config, "sbx", "project_path")
        if project_path is not None:
            root = _resolve_project_path(str(project_path))
            config_path = root / ".sbx.toml"
        else:
            root = Path.cwd().resolve(strict=False)
            config_path = root / ".sbx.toml"
    return {
        "project_root": str(root.expanduser().resolve(strict=False)),
        "config_path": str(config_path.expanduser().resolve(strict=False)),
    }


def _same_path_mount(path_value: str) -> str:
    resolved = _resolve_project_path(path_value)
    return f"{resolved}:{resolved}"


def _workspace_mounts_from_specs(mounts: Sequence[str], *, writable: bool) -> list[dict[str, Any]]:
    workspace_mounts: list[dict[str, Any]] = []
    guest_paths: set[str] = set()
    for spec in mounts:
        host_str, guest_path = spec.rsplit(":", 1) if ":" in spec else (spec, spec)
        host_path = _resolve_project_path(host_str)
        if not host_path.exists() or not host_path.is_dir():
            raise ConfigError(f"mount host path must be an existing directory: {host_path}")
        if not guest_path.startswith("/"):
            raise ConfigError(f"mount guest path must be absolute: {guest_path}")
        if guest_path in guest_paths:
            raise ConfigError(f"duplicate mount guest path: {guest_path}")
        guest_paths.add(guest_path)
        workspace_mounts.append(
            {
                "host_path": str(host_path),
                "guest_path": guest_path,
                "mount_tag": None,
                "writable": writable,
            }
        )
    return workspace_mounts


def _warn_running_mount_drift(
    vm_name: str, mounts: Sequence[str] | None, *, writable_mounts: bool
) -> None:
    if mounts is None:
        return
    current = vm_state.existing_vm_start_config(vm_name)
    if current is None or current[0] != "running":
        return
    desired_mounts = _workspace_mounts_from_specs(mounts, writable=writable_mounts)
    if current[1].get("workspace_mounts") != desired_mounts:
        print(
            f"sbx: VM '{vm_name}' is running with mounts that differ from current config.",
            file=sys.stderr,
        )
        print("sbx: Current session will use the VM's existing mounts.", file=sys.stderr)
        print(
            f"sbx: Run `sbx stop {vm_name}` then `sbx run {vm_name}` to apply config mounts.",
            file=sys.stderr,
        )


def _warn_running_resource_drift(vm_name: str, *, memory: int | None, cpus: int | None) -> None:
    current = vm_state.existing_vm_start_config(vm_name)
    if current is None or current[0] != "running":
        return
    config = current[1]
    if (memory is None or config.get("memory") == memory) and (
        cpus is None or config.get("vcpu_count") == cpus
    ):
        return
    print(
        f"sbx: VM '{vm_name}' is running with memory/cpus that differ from current config.",
        file=sys.stderr,
    )
    print(
        f"sbx: Run `sbx stop {vm_name}` then `sbx run {vm_name}` to apply them.",
        file=sys.stderr,
    )


def _sync_existing_vm_start_config(
    vm_name: str,
    mounts: Sequence[str] | None,
    *,
    writable_mounts: bool,
    port_forwards: Sequence[str],
    project: Mapping[str, str] | None = None,
    json_output: bool = False,
    memory: int | None = None,
    cpus: int | None = None,
) -> None:
    if project is not None:
        vm_metadata.validate_vm_project(vm_name, project)
    current = vm_state.existing_vm_start_config(vm_name)
    if current is None or current[0] in {"running", "paused"}:
        return

    desired_mounts = (
        _workspace_mounts_from_specs(mounts, writable=writable_mounts)
        if mounts is not None
        else None
    )
    desired_forwards = network.port_forwards_from_specs(port_forwards)
    updated: list[str] = []
    with sqlite3.connect(SMOLVM_DB_PATH.expanduser()) as conn:
        config = current[1]
        if desired_mounts is not None and config.get("workspace_mounts") != desired_mounts:
            config["workspace_mounts"] = desired_mounts
            updated.append("mounts")
        if config.get("port_forwards", []) != desired_forwards:
            config["port_forwards"] = desired_forwards
            updated.append("port forwards")
        if memory is not None and config.get("memory") != memory:
            config["memory"] = memory
            updated.append("memory")
        if cpus is not None and config.get("vcpu_count") != cpus:
            config["vcpu_count"] = cpus
            updated.append("cpus")
        if not updated:
            return
        conn.execute(
            "UPDATE vms SET config = ? WHERE id = ?",
            (json.dumps(config, separators=(",", ":")), vm_name),
        )
    print(
        f"sbx: updated {', '.join(updated)} for existing VM '{vm_name}'",
        file=sys.stderr if json_output else sys.stdout,
    )


def _project_guest_cwd(path_value: Any, *, explicit: bool = False) -> str | None:
    if path_value is None:
        return None
    project = _resolve_project_path(str(path_value))
    cwd = Path.cwd().resolve()
    return str(cwd if not explicit and cwd.is_relative_to(project) else project)


def _mounted_guest_cwd(vm_name: str, requested: str | None) -> str | None:
    current = vm_state.existing_vm_start_config(vm_name)
    if current is None:
        return requested
    target = Path(requested) if requested is not None else Path.cwd().resolve()
    mounts = current[1].get("workspace_mounts", [])
    for mount in sorted(mounts, key=lambda item: len(Path(item["host_path"]).parts), reverse=True):
        host = Path(mount["host_path"]).resolve()
        if target.is_relative_to(host):
            return str(Path(mount["guest_path"]) / target.relative_to(host))
    if requested is not None:
        raise ConfigError(
            f"session directory {requested!r} is not mounted in VM {vm_name!r}; "
            "stop the VM and use `sbx run` to apply project mounts"
        )
    return None


def _sync_forwarded_env_or_error(
    vm_id: str, env_values: Mapping[str, str | None], *, guest=None
) -> bool:
    try:
        guest_setup.sync_forwarded_env(vm_id, env_values, guest=guest)
    except Exception as exc:  # noqa: BLE001 - keep CLI errors user-friendly.
        details = bootstrap.redact(str(exc), env_values.values())
        print(f"sbx: failed to sync environment for VM {vm_id!r}: {details}", file=sys.stderr)
        return False
    return True


def _validate_cpus(value: Any) -> int:
    try:
        cpus = int(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError("[sbx].cpus must be an integer") from exc
    if not 1 <= cpus <= 32:
        raise ConfigError("[sbx].cpus must be between 1 and 32")
    return cpus


def _validate_memory(value: Any) -> int:
    try:
        memory = int(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError("[sbx].memory must be an integer") from exc
    if not 128 <= memory <= sbx.smolvm_compat.MAX_MEMORY_MIB:
        raise ConfigError("[sbx].memory must be between 128 and 32768")
    return memory


def _validate_boot_timeout(value: Any) -> float:
    timeout = float(value)
    if timeout <= 0:
        raise ConfigError("[sbx].boot_timeout must be greater than 0")
    return timeout


def _smolvm_error_message(completed: subprocess.CompletedProcess[str]) -> str:
    try:
        error = json.loads(completed.stdout)["error"]
        message = error.get("message") if isinstance(error, Mapping) else None
    except (KeyError, TypeError, json.JSONDecodeError):
        message = None
    if isinstance(message, str) and message.strip():
        return message.strip()
    detail = (completed.stderr or completed.stdout or "").strip()
    return detail or f"smolvm exited with status {completed.returncode}"


def _smolvm_info_vm(vm_id: str) -> Mapping[str, Any] | None:
    """Return smolvm's VM record, or None only when the VM does not exist.

    Any other failure raises ConfigError so callers never mistake an unreadable VM
    for a missing one (and then try to create a duplicate).
    """
    completed = runtime.run_smolvm_capture(["sandbox", "info", vm_id, "--json"])
    if completed is None:
        raise ConfigError(f"cannot inspect VM {vm_id!r}: smolvm could not be run")
    if completed.returncode != 0:
        message = _smolvm_error_message(completed)
        if message == f"VM {vm_id!r} not found":
            return None
        raise ConfigError(f"cannot inspect VM {vm_id!r}: {message}")
    try:
        payload = json.loads(completed.stdout)
        vm = payload["data"]["vm"]
    except (KeyError, TypeError, json.JSONDecodeError) as exc:
        raise ConfigError(f"cannot inspect VM {vm_id!r}: unexpected smolvm output") from exc
    if not isinstance(vm, Mapping):
        raise ConfigError(f"cannot inspect VM {vm_id!r}: unexpected smolvm output")
    return vm


def _smolvm_info_vm_or_warn(vm_id: str) -> Mapping[str, Any] | None:
    try:
        return _smolvm_info_vm(vm_id)
    except ConfigError as exc:
        print(f"sbx: warning: {exc}", file=sys.stderr)
        return None


def _get_existing_vm_status(vm_id: str) -> str | None:
    vm = _smolvm_info_vm(vm_id)
    if vm is None:
        return None
    status = vm.get("status")
    return status if isinstance(status, str) else None


def _print_table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> None:
    widths = [len(header) for header in headers]
    for row in rows:
        widths = [max(width, len(value)) for width, value in zip(widths, row, strict=True)]
    header_line = "  ".join(
        header.ljust(width) for header, width in zip(headers, widths, strict=True)
    )
    print(header_line.rstrip())
    for row in rows:
        line = "  ".join(value.ljust(width) for value, width in zip(row, widths, strict=True))
        print(line.rstrip())


def _global_agent() -> str | None:
    agent = None
    for path in DEFAULT_CONFIG_PATHS:
        if path.exists():
            with suppress(ConfigError, ValueError):
                agent = _sbx_config(_read_toml(path)).get("agent") or agent
    return agent


def _vm_agent(saved: Mapping[str, Any], global_agent: str | None) -> str | None:
    """Agent recorded at creation, else [sbx].agent with `sbx run`'s config precedence."""
    if saved.get("agent"):
        return str(saved["agent"])
    config_path = saved.get("config_path")
    if not config_path:
        return None
    try:  # ValueError: non-UTF-8 files; one bad project must not break the listing.
        project_agent = _sbx_config(_read_toml(Path(config_path))).get("agent")
    except (ConfigError, ValueError):
        return None
    return str(project_agent or global_agent or "pi")


def cmd_list(args: argparse.Namespace) -> int:
    metadata = vm_metadata.load_vm_metadata()
    global_agent = _global_agent()
    rows = []
    for vm in vm_state.smolvm_vms(all_vms=not args.running):
        name = str(getattr(vm, "vm_id", "-"))
        status = getattr(getattr(vm, "status", "-"), "value", getattr(vm, "status", "-"))
        saved = metadata.get(name, {})
        rootfs = getattr(getattr(vm, "config", None), "rootfs_path", None)
        disk = Path(rootfs) if rootfs is not None else None
        # Per-VM disks live in SmolVM's disks dir, so the image comes from sbx metadata,
        # or for older VMs from the (never copied) kernel's image directory.
        image_value = saved.get("image")
        image_path = Path(image_value) if image_value else None
        kernel = getattr(getattr(vm, "config", None), "kernel_path", None)
        if image_path is None and kernel is not None:
            kernel_dir = Path(kernel).parent
            if (kernel_dir / "smolvm-image.json").is_file():
                image_path = kernel_dir
        rows.append(
            {
                "name": name,
                "status": str(status),
                "project": saved.get("project_root"),
                "agent": _vm_agent(saved, global_agent),
                "image": image_path.name if image_path is not None else None,
                "image_path": str(image_path) if image_path is not None else None,
                "image_size_bytes": lifecycle_warnings.disk_usage_bytes(image_path),
                "disk_used_bytes": lifecycle_warnings.disk_usage_bytes(disk),
                "disk_size_bytes": lifecycle_warnings.rootfs_size_bytes(disk),
                "ssh_port": getattr(getattr(vm, "network", None), "ssh_host_port", None),
            }
        )
    if args.json:
        print(json.dumps(rows, indent=2, sort_keys=True))
    else:
        _print_table(
            (
                "NAME",
                "STATUS",
                "PROJECT",
                "AGENT",
                "IMAGE",
                "IMAGE SIZE",
                "DISK USED",
                "DISK SIZE",
                "SSH",
            ),
            [
                [
                    row["name"],
                    row["status"],
                    row["project"] or "-",
                    row["agent"] or "-",
                    row["image"] or "-",
                    lifecycle_warnings.format_size(row["image_size_bytes"]),
                    lifecycle_warnings.format_size(row["disk_used_bytes"]),
                    lifecycle_warnings.format_size(row["disk_size_bytes"]),
                    str(row["ssh_port"]) if row["ssh_port"] is not None else "-",
                ]
                for row in rows
            ],
        )
    return 0


def _print_boot_timeout_running_hint(vm_id: str, boot_timeout: float) -> None:
    print(
        f"sbx: VM '{vm_id}' started, but SSH was not ready within {boot_timeout:g}s.",
        file=sys.stderr,
    )
    print(
        "sbx: The VM is still running and may finish booting shortly. "
        f"Try `sbx run {vm_id}` again, or increase the timeout with "
        f"`sbx run {vm_id} --boot-timeout {int(max(boot_timeout * 2, boot_timeout + 1))}`.",
        file=sys.stderr,
    )
    print(
        "sbx: To make it persistent, set `[sbx].boot_timeout` in .sbx.toml.",
        file=sys.stderr,
    )
    print("sbx: If this keeps happening, run `sbx doctor`.", file=sys.stderr)


def _maybe_print_boot_timeout_running_hint(vm_id: str | None, boot_timeout: float) -> bool:
    if not vm_id:
        return False
    try:
        status = _get_existing_vm_status(vm_id)
    except ConfigError:
        return False
    if status != "running":
        return False
    _print_boot_timeout_running_hint(vm_id, boot_timeout)
    return True


def _start_existing_vm_if_needed(
    vm_id: str,
    status: str,
    boot_timeout: float,
    *,
    json_output: bool = False,
    gateway_config: gateway.GatewayConfig | None = None,
    gateway_holder: list[gateway.GatewayController] | None = None,
) -> int:
    if status in {"running", "paused"}:
        if gateway_config is not None:
            try:
                live = gateway.control_request(vm_id, "status")
            except (gateway.GatewayLifecycleError, gateway.GatewayStateError):
                live = None
            if live is None or live.get("status") not in {"ready", "recovering"}:
                print(
                    f"sbx: VM '{vm_id}' is {status} without its configured gateway; "
                    f"run `sbx stop {vm_id}` before retrying.",
                    file=sys.stderr,
                )
                return 1
            if live["config_digest"] != gateway_config.digest(vm_id, live["generation"]):
                print(
                    f"sbx: gateway configuration for VM '{vm_id}' changed; stop/start required.",
                    file=sys.stderr,
                )
                return 1
        elif gateway.active(vm_id):
            print(
                f"sbx: gateway configuration for VM '{vm_id}' was removed; stop/start required.",
                file=sys.stderr,
            )
            return 1
        if status == "running":
            return 0
    if status == "error":
        print(f"sbx: VM '{vm_id}' is in error state.", file=sys.stderr)
        print(
            "sbx: Run `sbx doctor --fix` to repair local VM bookkeeping, "
            f"then retry `sbx run {vm_id}`.",
            file=sys.stderr,
        )
        print(f"sbx: If it still fails, run `sbx recreate {vm_id} --force`.", file=sys.stderr)
        return 1
    current = vm_state.existing_vm_start_config(vm_id)
    if current is not None:
        config = current[1]
        for key in ("kernel_path", "rootfs_path"):
            value = config.get(key)
            if value is not None and not Path(str(value)).expanduser().exists():
                print(
                    f"sbx: VM '{vm_id}' references missing boot artifact: {value}",
                    file=sys.stderr,
                )
                print(
                    "sbx: This VM was likely created from a temporary or removed image.",
                    file=sys.stderr,
                )
                print(f"sbx: Run `sbx recreate {vm_id} --force`.", file=sys.stderr)
                return 1
    try:
        if gateway_config is not None and status != "paused":
            with guest_setup.open_guest(vm_id) as vm:
                _start_gateway_vm(vm, gateway_config, boot_timeout, gateway_holder)
        else:
            guest_setup.start_vm(vm_id, boot_timeout=boot_timeout, status=status)
    except Exception as exc:  # noqa: BLE001 - preserve CLI startup diagnostics.
        print(f"sbx: failed to start VM {vm_id!r}: {exc}", file=sys.stderr)
        if isinstance(exc, (TimeoutError, OperationTimeoutError)):
            _maybe_print_boot_timeout_running_hint(vm_id, boot_timeout)
        return 1
    return 0


def _start_gateway_vm(
    vm: smolvm.SmolVM,
    config: gateway.GatewayConfig,
    boot_timeout: float,
    holder: list[gateway.GatewayController] | None,
    *,
    provider_environment: Mapping[str, str] | None = None,
) -> None:
    network_info = vm._info.network
    if network_info is None or not 1 <= network_info.ssh_host_port <= 65535:
        raise ConfigError("gateway VM SSH endpoint is unavailable")
    if any(rule.id == "sbx-ssh" for rule in config.ingress):
        raise ConfigError("gateway ingress ID 'sbx-ssh' is reserved")
    config = replace(
        config,
        ingress=(
            *config.ingress,
            gateway.IngressRule(
                id="sbx-ssh",
                listen_host="127.0.0.1",
                host_port=network_info.ssh_host_port,
                guest_address=gateway.GUEST_ADDRESS,
                guest_port=22,
                source="controller",
            ),
        ),
    )
    controller = gateway.PersistentGatewayController(config, str(vm.vm_id))
    controller.prepare(provider_environment=provider_environment)
    try:
        pid = smolvm_network.start_vm(
            vm,
            smolvm_network.ExternalNetworkBackend(
                "unix-stream", controller.qemu_socket, "qemu-connects", controller.mac
            ),
            boot_timeout=boot_timeout,
        )
        controller.vm_network_ready(pid, boot_timeout)
        vm.wait_for_ssh(timeout=boot_timeout)
        resolver = vm.run(
            "printf '%s\\n' 'nameserver 192.0.2.1' > /etc/resolv.conf", timeout=boot_timeout
        )
        if resolver.exit_code != 0:
            raise ConfigError("could not configure the guest gateway resolver")
        guest_setup.sync_network_credentials(str(vm.vm_id), controller.credential_placeholders)
        ca = gateway_ca.finalize_ca_state(controller.directory)  # type: ignore[arg-type]
        gateway_ca.install_guest_ca(str(vm.vm_id), ca)
        controller.check()
        guest_setup.retain_started_vm(vm)
    except BaseException:
        with suppress(Exception):
            controller.drain()
        with suppress(Exception):
            vm.stop()
        controller.rollback("startup_failed")
        raise
    if holder is not None:
        holder.append(controller)


def _stop_gateway(
    vm_id: str, controller: gateway.GatewayController | None = None, *, only_if_idle: bool = False
) -> int:
    drain_error: Exception | None = None
    attempted = False

    def drain() -> None:
        nonlocal drain_error, attempted
        attempted = True
        try:
            gateway.drain(vm_id) if controller is None else controller.drain()
        except (gateway.GatewayLifecycleError, gateway.GatewayStateError) as exc:
            # An explicit stop must still stop QEMU when its gateway is unreachable.
            drain_error = exc

    try:
        rc = guest_setup.stop_vm(vm_id, only_if_idle=only_if_idle, before_stop=drain)
    except BaseException:
        if attempted:
            with suppress(Exception):
                gateway.stop(vm_id) if controller is None else controller.close()
        raise
    if not attempted or rc != 0:
        return rc
    try:
        gateway.stop(vm_id) if controller is None else controller.close()
    except (gateway.GatewayLifecycleError, gateway.GatewayStateError) as exc:
        print(f"sbx: failed to clean up gateway for VM {vm_id!r}: {exc}", file=sys.stderr)
        return rc or 1
    if drain_error is not None:
        runtime.debug(f"gateway drain failed before VM stop: {drain_error}")
    return rc


def _stop_vm_if_last_session(
    vm_id: str,
    *,
    stop_on_exit: bool,
    gateway_controller: gateway.GatewayController | None = None,
) -> None:
    if not stop_on_exit:
        runtime.debug(f"not stopping {vm_id}: stop_on_exit disabled")
        return
    try:
        if gateway_controller is not None or gateway.active(vm_id):
            _stop_gateway(vm_id, gateway_controller, only_if_idle=True)
        else:
            guest_setup.stop_vm(vm_id, only_if_idle=True)
    except ConfigError as exc:
        print(f"sbx: warning: {exc}", file=sys.stderr)


def _warn_initial_state_copy(vm_name: str) -> None:
    print(
        f"sbx: warning: [sbx].copy_host_credentials=true; host agent directories "
        f"for VM {vm_name!r}, including tokens, settings, and sessions, may be copied.",
        file=sys.stderr,
    )


def _print_provisioning_failure(vm_name: str, error: str, *, was_provisioned: bool) -> None:
    print(f"sbx: provisioning VM {vm_name!r} failed: {error}", file=sys.stderr)
    print(f"sbx: VM {vm_name!r} is still running.", file=sys.stderr)
    if was_provisioned:
        print("sbx: Its previous successful provisioning state remains recorded.", file=sys.stderr)
    print(f"sbx: Inspect: sbx shell {vm_name} --root", file=sys.stderr)
    print(f"sbx: Retry:   sbx run {vm_name} --reprovision --no-attach", file=sys.stderr)
    print(f"sbx: Stop:    sbx stop {vm_name}", file=sys.stderr)


def _post_start_actions(
    *,
    vm_name: str,
    started_now: bool,
    command: str | None,
    attach: bool,
    run_user: str | None,
    auth_port: bool | None,
    auth_forwards: list[tuple[int, int]] | None = None,
    auth_host_port: int = 0,
    auth_guest_port: int = 0,
    stop_on_exit: bool,
    cwd: str | None = None,
    git_config_text: str | None = None,
    session_kind: str = "run",
    gateway_controller: gateway.GatewayController | None = None,
    env_values: Mapping[str, str | None] | None = None,
    provision: bool = False,
    was_provisioned: bool = False,
    runtime_install: list[str] | None = None,
    install_timeout: int = 600,
    copy_initial_state: bool = False,
    require_provisioned: bool = True,
    agent_name: str | None = None,
    diagnostic_root: bool = False,
    operation: vm_metadata.Lifecycle | None = None,
    boot_prepared: bool = False,
    created_config: bool | None = None,
    boot_timeout: float = DEFAULT_BOOT_TIMEOUT,
) -> int:
    env_values = env_values or {}
    metadata = vm_metadata.load_vm(vm_name)
    runtime_user = metadata.get("run_user") if metadata else None
    if not isinstance(runtime_user, str):
        raise ConfigError(f"VM {vm_name!r} has no trusted sbx runtime identity")
    runtime_user = guest_setup.validate_run_user(runtime_user)
    if run_user is not None and run_user != runtime_user:
        raise ConfigError(f"VM {vm_name!r} is provisioned for {runtime_user!r}, not {run_user!r}")
    needs_boot_setup = started_now or provision
    registered = False
    attempted_attach = False
    created_auth_tunnels: list[dict[str, Any]] = []
    provisioning_complete = False
    try:
        try:
            with ExitStack() as scope:
                operation = operation or vm_metadata.Lifecycle()
                scope.callback(operation.close)
                guest = None
                if needs_boot_setup:
                    operation.lock(vm_name)
                if diagnostic_root and started_now:
                    guest_setup.wait_for_control(vm_name, timeout=boot_timeout)
                if needs_boot_setup and not diagnostic_root:
                    guest = scope.enter_context(
                        guest_setup.bootstrap_session(
                            vm_name, runtime_user, env_values=env_values, timeout=boot_timeout
                        )
                    )
                    if not boot_prepared:
                        guest_setup.prepare_boot(vm_name, runtime_user, env_values, guest=guest)
                    elif not _sync_forwarded_env_or_error(vm_name, env_values, guest=guest):
                        return 1
                elif not diagnostic_root and not _sync_forwarded_env_or_error(vm_name, env_values):
                    return 1
                if require_provisioned and not provision and not metadata.get("provisioned"):
                    print(
                        f"sbx: VM {vm_name!r} has not completed provisioning; "
                        f"run `sbx run {vm_name} --reprovision --no-attach`",
                        file=sys.stderr,
                    )
                    return 1
                if provision:
                    if copy_initial_state and not was_provisioned:
                        guest.phase("credentials")
                    guest.phase("ssh", {"public_key": guest.vm.info.config.ssh_public_key})
                    if runtime_user != "root":
                        guest_setup.ensure_kvm_access(vm_name, runtime_user, guest=guest)
                    guest_setup.install_runtime_tools(
                        vm_name, runtime_user, runtime_install or [], install_timeout, guest=guest
                    )
                    if not was_provisioned:
                        guest_setup.install_git_config(
                            vm_name, runtime_user, git_config_text, guest=guest
                        )
                    if runtime_user != "root":
                        guest_setup.ensure_rootless_docker(vm_name, runtime_user, guest=guest)
                elif needs_boot_setup and not diagnostic_root and runtime_user != "root":
                    guest_setup.ensure_kvm_access(vm_name, runtime_user, guest=guest)
                    guest_setup.ensure_rootless_docker(vm_name, runtime_user, guest=guest)
                session_cwd = (
                    _mounted_guest_cwd(vm_name, cwd) if attach and not diagnostic_root else None
                )
                if provision:
                    guest.phase("check")
                    vm_metadata.mark_provisioned(vm_name)
                    provisioning_complete = True
                open_auth = (
                    auth_port if auth_port is not None else provision and not was_provisioned
                )
                if attach and not diagnostic_root and open_auth:
                    port_rc, created_auth_tunnels = network.expose_auth_ports(
                        vm_name,
                        auth_forwards
                        if auth_forwards is not None
                        else [(auth_host_port, auth_guest_port)],
                    )
                    if port_rc != 0:
                        print(
                            f"sbx: auth forwarding failed; retry `sbx run {vm_name} --auth-port` "
                            "or use `sbx network auth-port` with an explicit profile.",
                            file=sys.stderr,
                        )
                        return port_rc
                if attach:
                    with session_state.session_lock():
                        # Boot setup still owns the lifecycle lock; read-only reuse does not.
                        if not needs_boot_setup and _get_existing_vm_status(vm_name) != "running":
                            print(
                                f"sbx: VM {vm_name!r} stopped before attachment; "
                                f"retry `sbx run {vm_name}`",
                                file=sys.stderr,
                            )
                            return 1
                        session_state.register_session(vm_name, session_kind)
                        registered = True
        except Exception as exc:  # noqa: BLE001 - preserve provisioning diagnostics.
            details = bootstrap.redact(str(exc), env_values.values())
            if provision and not provisioning_complete:
                _print_provisioning_failure(vm_name, details, was_provisioned=was_provisioned)
            elif isinstance(exc, ConfigError) or env_values:
                print(
                    f"sbx: runtime startup check failed for VM {vm_name!r}: {details}",
                    file=sys.stderr,
                )
                print(f"sbx: VM {vm_name!r} is still running.", file=sys.stderr)
                print(f"sbx: Inspect: sbx shell {vm_name} --root", file=sys.stderr)
                print(f"sbx: Retry:   sbx run {vm_name} --reprovision --no-attach", file=sys.stderr)
                print(f"sbx: Or stop/start: sbx stop {vm_name}; sbx run {vm_name}", file=sys.stderr)
            else:
                raise
            return 1
        # shortcut: running VMs skip failed boot work; use --reprovision to retry it.

        if created_config is not None:
            _print_created(
                vm_name,
                config_created=created_config,
                agent=agent_name or command,
                attach=attach,
                run_user=run_user,
            )
        if not attach:
            return 0
        try:
            attempted_attach = True
            rc = guest_setup.attach(
                vm_name, command, user=run_user, cwd=session_cwd, run=runtime.run
            )
        except ConfigError as exc:
            attempted_attach = False
            print(f"sbx: {exc}", file=sys.stderr)
            return 2
        if rc != 0 and command is not None:
            print(
                f"sbx: agent {agent_name or command!r} exited with status {rc}",
                file=sys.stderr,
            )
        return rc
    finally:
        if created_auth_tunnels:
            try:
                network.close_session_auth_ports(vm_name, created_auth_tunnels)
            except OSError as exc:
                print(f"sbx: warning: auth tunnel cleanup failed: {exc}", file=sys.stderr)
        if registered:
            with session_state.session_lock():
                remaining = session_state.unregister_session(vm_name)
            runtime.debug(f"unregistered session for {vm_name}; remaining={remaining}")
            if attempted_attach:
                _stop_vm_if_last_session(
                    vm_name, stop_on_exit=stop_on_exit, gateway_controller=gateway_controller
                )


def _arg_or_config(
    args: argparse.Namespace,
    attr: str,
    config: Mapping[str, Any],
    section: str,
    key: str | None = None,
    default: Any = None,
) -> Any:
    value = getattr(args, attr, None)
    if value is not None:
        return value
    return _cfg(config, section, key or attr, default)


def _manifest_sbx(manifest: Mapping[str, Any]) -> Mapping[str, Any]:
    sbx = manifest.get("sbx", {})
    if not isinstance(sbx, Mapping):
        raise ConfigError("image manifest field 'sbx' must be an object")
    return sbx


def _warn_obsolete_manifest_fields(manifest: Mapping[str, Any]) -> None:
    obsolete = [key for key in ("agent", "launch_command") if key in _manifest_sbx(manifest)]
    if obsolete:
        fields = ", ".join(f"sbx.{key}" for key in obsolete)
        print(
            f"sbx: warning: obsolete image manifest field(s) {fields} are ignored; "
            "remove them from the manifest or rebuild the image",
            file=sys.stderr,
        )


def _manifest_run_user(manifest: Mapping[str, Any]) -> str | None:
    value = _manifest_sbx(manifest).get("run_user")
    if value is None:
        return None
    if not isinstance(value, str):
        raise ConfigError("image manifest field 'sbx.run_user' must be a string")
    return guest_setup.validate_run_user(value)


def _project_config_path() -> Path:
    return Path.cwd() / ".sbx.toml"


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    return json.dumps(str(value), ensure_ascii=False).replace("\x7f", "\\u007f")


def _project_config_values(
    args: argparse.Namespace, config: Mapping[str, Any], *, vm_name: str, agent: str
) -> dict[str, Any]:
    # A new local project must retain choices loaded from its previous config source.
    inherit = getattr(args, "write_config", False) and not _project_config_path().exists()
    inherited = _sbx_config(config) if inherit else {}
    values = {
        key: inherited[key]
        for key in (
            "os",
            "backend",
            "copy_host_credentials",
            "git_config",
            "port_forwards",
            "auth_port",
            "auth_host_port",
            "auth_guest_port",
            "auth_provider",
        )
        if key in inherited
    }
    values.update(name=vm_name, agent=agent)
    if getattr(args, "write_config", False) and getattr(config, "project_env_reset", False):
        # Keep defaults blocked even when the reset source is absent on the next run.
        values["env"] = []
    elif getattr(args, "env", None) is not None:
        values["env"] = args.env
    for key in (
        "image",
        "memory",
        "cpus",
        "disk_size",
        "project_path",
        "run_user",
        "mount",
        "writable_mounts",
        "runtime_install",
        "auth_port",
        "auth_provider",
        "boot_timeout",
        "install_timeout",
        "stop_on_exit",
    ):
        value = getattr(args, key, None)
        if value is None:
            value = inherited.get(key)
        if value is not None:
            values[key] = value
    return values


def _insert_missing_sbx_values(text: str, values: Mapping[str, Any]) -> tuple[str, list[str]]:
    try:
        parsed = tomllib.loads(text)
        existing_sbx = _sbx_config(parsed)
    except (ConfigError, tomllib.TOMLDecodeError):
        existing_sbx = {}
    missing = [key for key in values if key not in existing_sbx]
    if not missing:
        return text, []

    lines_to_add = [f"{key} = {_toml_value(values[key])}" for key in missing]
    lines = text.splitlines()
    sbx_header = next((i for i, line in enumerate(lines) if line.strip() == "[sbx]"), None)
    if sbx_header is None:
        prefix = "\n" if text and not text.endswith("\n") else ""
        return text + prefix + "[sbx]\n" + "\n".join(lines_to_add) + "\n", missing

    insert_at = len(lines)
    for index in range(sbx_header + 1, len(lines)):
        stripped = lines[index].strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            insert_at = index
            break
    updated = lines[:insert_at] + lines_to_add + lines[insert_at:]
    return "\n".join(updated) + "\n", missing


def _write_project_config_values(path: Path, values: Mapping[str, Any]) -> list[str]:
    if path.exists():
        original = path.read_text(encoding="utf-8")
        updated, added = _insert_missing_sbx_values(original, values)
        if added:
            path.write_text(updated, encoding="utf-8")
        return added

    path.write_text(
        "# Project defaults for sbx. Edit as needed.\n"
        "[sbx]\n"
        + "\n".join(f"{key} = {_toml_value(value)}" for key, value in values.items())
        + "\n",
        encoding="utf-8",
    )
    return list(values)


def _maybe_write_project_config(
    args: argparse.Namespace,
    config: Mapping[str, Any],
    *,
    vm_name: str,
    agent: str,
    created: bool,
) -> bool:
    action = getattr(args, "action", None)
    write_config = getattr(args, "write_config", None)
    if action not in {"run", "create"} and not (action == "recreate" and write_config):
        return False
    path = _project_config_path()
    exists = path.exists()
    if getattr(config, "project_config", None) is not None and write_config is not True:
        return False
    if exists and write_config is not True:
        return False
    if not exists and not created and write_config is not True:
        return False

    values = _project_config_values(args, config, vm_name=vm_name, agent=agent)
    if not exists:
        values.update(
            {
                "copy_host_credentials": bool(_cfg(config, "sbx", "copy_host_credentials", False)),
                "git_config": bool(_cfg(config, "sbx", "git_config", True)),
            }
        )
    added = _write_project_config_values(path, values)
    if not exists and not created:
        print(f"sbx: wrote {path.name} for project defaults", file=sys.stderr)
    elif added and exists:
        print(
            f"sbx: updated {path.name} with missing project defaults: {', '.join(added)}",
            file=sys.stderr,
        )
    elif exists:
        print(
            f"sbx: {path.name} already contains project defaults; no changes made",
            file=sys.stderr,
        )
    return not exists and created


def _print_created(
    vm_name: str,
    *,
    config_created: bool,
    agent: str,
    attach: bool,
    run_user: str | None = None,
) -> None:
    if config_created:
        print(f"Created sandbox '{vm_name}'.")
        print("Wrote .sbx.toml.\n")
        print("Run agent:  sbx run")
        print("Open shell: sbx shell")
        print("Stop:       sbx stop")
        print("Remove:     sbx rm")
    elif attach:
        user = f" as user {run_user}" if run_user else ""
        print(f"Started '{vm_name}'. Launching {agent}{user}...")
    else:
        print(f"Started '{vm_name}'.")


def _start_local_image(
    *,
    args: argparse.Namespace,
    config: Mapping[str, Any],
    image_dir: Path,
    manifest: Mapping[str, Any],
    agent: str,
    mounts: Sequence[str],
    writable_mounts: bool,
    attach: bool,
    run_user: str | None,
    auth_port: bool | None,
    auth_host_port: int,
    auth_guest_port: int,
    stop_on_exit: bool,
    cwd: str | None,
    git_config_text: str | None,
    runtime_install: list[str] | None = None,
    install_timeout: int = 600,
    copy_initial_state: bool = False,
    env_values: Mapping[str, str | None] | None = None,
    port_forwards: Sequence[str] = (),
    auth_forwards: list[tuple[int, int]] | None = None,
    operation: vm_metadata.Lifecycle | None = None,
    gateway_config: gateway.GatewayConfig | None = None,
    gateway_holder: list[gateway.GatewayController] | None = None,
) -> int:
    _warn_obsolete_manifest_fields(manifest)

    kernel_path = lifecycle_warnings.manifest_path(image_dir, manifest, "kernel")
    rootfs_path = lifecycle_warnings.manifest_path(image_dir, manifest, "rootfs")
    if not kernel_path.is_file():
        raise ConfigError(f"image kernel not found: {kernel_path}")
    if not rootfs_path.is_file():
        raise ConfigError(f"image rootfs not found: {rootfs_path}")

    initrd_value = manifest.get("initrd")
    initrd_path = None
    if initrd_value is not None:
        initrd_path = lifecycle_warnings.manifest_path(image_dir, manifest, "initrd")
        if not initrd_path.is_file():
            raise ConfigError(f"image initrd not found: {initrd_path}")

    boot_args = manifest.get("boot_args")
    if boot_args is not None and not isinstance(boot_args, str):
        raise ConfigError("image manifest field 'boot_args' must be a string")
    if boot_args is None:
        boot_args = "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/init"

    private_key, public_key = smolvm.utils.ensure_ssh_key(Path.home() / ".smolvm" / "keys")
    requested_name = _arg_or_config(args, "name", config, "sbx")
    memory = _validate_memory(_arg_or_config(args, "memory", config, "sbx", default=512))
    cpus_value = _arg_or_config(args, "cpus", config, "sbx")
    disk_size = _arg_or_config(args, "disk_size", config, "sbx")
    boot_timeout = _validate_boot_timeout(
        _arg_or_config(args, "boot_timeout", config, "sbx", default=DEFAULT_BOOT_TIMEOUT)
    )

    # Auto microvm can stall in timer calibration under x86 TCG; use the SDK's q35 path.
    machine = (
        "q35"
        if platform.system() == "Linux"
        and platform.machine() in {"x86_64", "amd64"}
        and not os.access("/dev/kvm", os.R_OK | os.W_OK)
        else "auto"
    )
    vm_config: dict[str, Any] = {
        "qemu_machine": machine,
        "memory": memory,
        "kernel_path": kernel_path,
        "initrd_path": initrd_path,
        "rootfs_path": rootfs_path,
        "boot_args": boot_args,
        "backend": DEFAULT_BACKEND,
        "comm_channel": "ssh",
        "ssh_capable": True,
        "ssh_public_key": public_key.read_text(encoding="utf-8").strip(),
        "port_forwards": network.port_forwards_from_specs(port_forwards),
    }
    if cpus_value is not None:
        vm_config["vcpu_count"] = _validate_cpus(cpus_value)
    if disk_size is not None:
        disk_size_mib = int(disk_size)
        image_size_mib = lifecycle_warnings.rootfs_size_mib(rootfs_path)
        if image_size_mib is not None and disk_size_mib < image_size_mib:
            raise ConfigError(
                lifecycle_warnings.local_image_disk_size_error(disk_size_mib, image_size_mib)
            )
        vm_config["disk_size_mib"] = disk_size_mib
        if rootfs_path.suffix.lower() != ".qcow2":
            vm_config["grow_filesystem"] = True
    if requested_name:
        vm_config["vm_id"] = str(requested_name)

    vm = smolvm.SmolVM(
        smolvm.VMConfig(**vm_config),
        ssh_key_path=str(private_key),
        mounts=list(mounts),
        writable_mounts=writable_mounts,
    )
    with operation or vm_metadata.Lifecycle() as operation:
        try:
            vm_name = str(vm.vm_id)
            operation.lock(vm_name)
            vm_metadata.claim_vm(
                vm_name,
                _project_identity(args, config),
                run_user or "root",
                created=True,
                image=image_dir.resolve(),
                agent=agent,
            )
            if gateway_config is None:
                guest_setup.start_vm(vm_name, boot_timeout=boot_timeout, status="created")
            else:
                _start_gateway_vm(vm, gateway_config, boot_timeout, gateway_holder)
        finally:
            vm.close()
        config_created = _maybe_write_project_config(
            args, config, vm_name=vm_name, agent=agent, created=True
        )
        json_output = bool(getattr(args, "json", False))
        rc = _post_start_actions(
            vm_name=vm_name,
            started_now=True,
            command=LAUNCH_COMMANDS[agent],
            attach=attach,
            run_user=run_user,
            auth_port=auth_port,
            auth_forwards=auth_forwards,
            auth_host_port=auth_host_port,
            auth_guest_port=auth_guest_port,
            stop_on_exit=stop_on_exit,
            cwd=cwd,
            git_config_text=git_config_text,
            env_values=env_values,
            gateway_controller=gateway_holder[-1] if gateway_holder else None,
            provision=True,
            runtime_install=runtime_install,
            install_timeout=install_timeout,
            copy_initial_state=copy_initial_state,
            agent_name=agent,
            operation=operation,
            created_config=None if json_output else config_created,
            boot_timeout=boot_timeout,
        )
        if rc == 0 and json_output:
            print(json.dumps({"vm": {"name": vm_name, "status": "running"}}))
        return rc


def cmd_doctor(args: argparse.Namespace) -> int:
    rc = runtime.run_smolvm(["doctor", "--backend", DEFAULT_BACKEND])
    lifecycle_warnings.doctor_config_state(
        getattr(args, "config_data", {}), smolvm_info=_smolvm_info_vm_or_warn
    )
    return rc or doctor.run_doctor_checks(fix=bool(getattr(args, "fix", False)))


def cmd_completion(args: argparse.Namespace) -> int:
    print(completion_script(args.shell), end="")
    return 0


def cmd_image_build(args: argparse.Namespace) -> int:
    return build_debian.main_from_args(args)


def cmd_image_ls(args: argparse.Namespace) -> int:
    return sbx.image.ls.main_from_args(args)


def cmd_start(args: argparse.Namespace, operation: vm_metadata.Lifecycle | None = None) -> int:
    if operation is not None:
        return _cmd_start(args, operation)
    with vm_metadata.Lifecycle() as operation:
        return _cmd_start(args, operation)


def _cmd_start(args: argparse.Namespace, operation: vm_metadata.Lifecycle) -> int:
    config = args.config_data
    gateway_config = getattr(args, "gateway_config", None)
    gateway_holder: list[gateway.GatewayController] = []
    sbx_cfg = _sbx_config(config)
    project_identity = _project_identity(args, config)
    project_root = Path(project_identity["project_root"])
    attach = True if args.attach is None else bool(args.attach)
    if args.json and attach:
        print("sbx: run --json requires --no-attach", file=sys.stderr)
        return 2

    agent = args.agent or _cfg_agent(config)
    if agent not in AGENTS:
        print(f"sbx: agent must be one of: {', '.join(AGENTS)}", file=sys.stderr)
        return 2

    configured_backend = _cfg(config, "sbx", "backend", DEFAULT_BACKEND)
    if configured_backend != DEFAULT_BACKEND:
        print("sbx: other backends are not supported yet", file=sys.stderr)
        return 2

    memory_value = _arg_or_config(args, "memory", config, "sbx")
    disk_size_value = _arg_or_config(args, "disk_size", config, "sbx")
    install_timeout_value = _arg_or_config(args, "install_timeout", config, "sbx", default=600)
    try:
        disk_size_mib = int(disk_size_value) if disk_size_value is not None else None
    except (TypeError, ValueError) as exc:
        raise ConfigError("disk_size must be an integer") from exc
    memory_mib = _validate_memory(memory_value) if memory_value is not None else None
    install_timeout = _install_timeout(install_timeout_value)
    runtime_install = _runtime_install(args, config)
    reprovision = (
        bool(getattr(args, "reprovision", False))
        or getattr(args, "runtime_install", None) is not None
    )
    requested_os = str(_arg_or_config(args, "os", config, "sbx", default="debian"))
    boot_timeout = _validate_boot_timeout(
        _arg_or_config(args, "boot_timeout", config, "sbx", default=DEFAULT_BOOT_TIMEOUT)
    )

    mounts = (
        args.mount
        if args.mount is not None
        else _list_value(sbx_cfg.get("mount"), key="[sbx].mount")
    )
    effective_mounts: list[str] = []

    project_path = _arg_or_config(args, "project_path", config, "sbx")
    project_guest_cwd = _project_guest_cwd(project_path, explicit=args.project_path is not None)
    if project_path is not None:
        effective_mounts.append(_same_path_mount(str(project_path)))

    for mount in mounts or []:
        effective_mounts.append(mount if ":" in mount else _same_path_mount(mount))

    writable_mounts = bool(_arg_or_config(args, "writable_mounts", config, "sbx", default=False))
    if project_path is not None:
        writable_mounts = True

    run_user = _arg_or_config(args, "run_user", config, "sbx")
    if run_user is not None:
        run_user = guest_setup.validate_run_user(str(run_user))
    copy_host_credentials = bool(
        _arg_or_config(args, "copy_host_credentials", config, "sbx", default=False)
    )
    env_values = _resolve_env_selection(sbx_cfg, args.env)
    if gateway_config is not None and set(env_values) & (
        {credential.environment for credential in gateway_config.credentials}
        | {"SBX_NETWORK_CREDENTIAL_NAMES"}
    ):
        raise ConfigError("network credential environment collides with forwarded environment")
    runtime.debug(
        "run options: "
        f"agent={agent!r}, name={getattr(args, 'name', None)!r}, attach={attach!r}, "
        f"run_user={run_user!r}, copy_host_credentials={copy_host_credentials!r}, "
        f"env_names={list(env_values)!r}"
    )

    auth_port, auth_forwards = auth_ports.resolve(args, config, str(agent))
    if not attach:
        auth_port = False
    auth_host_port, auth_guest_port = auth_forwards[0] if auth_forwards else (0, 0)
    stop_on_exit = bool(_arg_or_config(args, "stop_on_exit", config, "sbx", default=True))
    git_config = bool(_arg_or_config(args, "git_config", config, "sbx", default=True))
    git_config_text = None
    cpus_value = _arg_or_config(args, "cpus", config, "sbx")
    cpus = _validate_cpus(cpus_value) if cpus_value is not None else None
    try:
        port_forwards = _list_value(sbx_cfg.get("port_forwards"), key="[sbx].port_forwards")
        parsed_port_forwards = network.port_forwards_from_specs(port_forwards)
    except ConfigError as exc:
        print(f"sbx: {exc}", file=sys.stderr)
        return 2

    image = lifecycle_warnings.path_from_config(_arg_or_config(args, "image", config, "sbx"))
    requested_name = _arg_or_config(args, "name", config, "sbx")
    if requested_name:
        requested_name = guest_setup.validate_vm_name(str(requested_name))
        if gateway_config is not None:
            gateway.validate_runtime_paths(str(requested_name))
        existing_status = _get_existing_vm_status(str(requested_name))
        saved_identity = vm_metadata.load_vm(str(requested_name))
        claim_changes = saved_identity is not None and any(
            saved_identity.get(key) != project_identity[key]
            for key in ("project_root", "config_path")
        )
        if existing_status != "running" or reprovision or env_values or claim_changes:
            operation.lock(str(requested_name))
            existing_status = _get_existing_vm_status(str(requested_name))
        runtime.debug(f"existing VM lookup: name={requested_name!r}, status={existing_status!r}")
        if existing_status is not None:
            if image is not None:
                existing_manifest = lifecycle_warnings.local_image_manifest(image)
                _warn_obsolete_manifest_fields(existing_manifest)
                if run_user is None:
                    run_user = _manifest_run_user(existing_manifest)
            if run_user is None:
                run_user = guest_setup.host_username()
            args.run_user = run_user
            metadata = vm_metadata.claim_vm(
                str(requested_name), project_identity, str(run_user or "root"), created=False
            )
            was_provisioned = bool(metadata.get("provisioned"))
            if existing_status != "running":
                try:
                    _sync_existing_vm_start_config(
                        str(requested_name),
                        effective_mounts,
                        writable_mounts=writable_mounts,
                        port_forwards=port_forwards,
                        project=project_identity,
                        json_output=bool(args.json),
                        memory=memory_mib,
                        cpus=cpus,
                    )
                except ConfigError as exc:
                    print(f"sbx: {exc}", file=sys.stderr)
                    return 2
            else:
                _warn_running_mount_drift(
                    str(requested_name), effective_mounts, writable_mounts=writable_mounts
                )
                _warn_running_resource_drift(str(requested_name), memory=memory_mib, cpus=cpus)
            start_rc = _start_existing_vm_if_needed(
                str(requested_name),
                existing_status,
                boot_timeout,
                json_output=bool(args.json),
                gateway_config=gateway_config,
                gateway_holder=gateway_holder,
            )
            if start_rc != 0:
                return start_rc
            if gateway_config is None:
                guest_setup.sync_network_credentials(str(requested_name), {})
            _maybe_write_project_config(
                args, config, vm_name=str(requested_name), agent=str(agent), created=False
            )
            if reprovision and not was_provisioned:
                if copy_host_credentials:
                    _warn_initial_state_copy(str(requested_name))
                if git_config:
                    git_config_text = guest_setup.host_git_config(project_root)
            rc = _post_start_actions(
                vm_name=str(requested_name),
                started_now=existing_status != "running",
                command=LAUNCH_COMMANDS[str(agent)],
                attach=attach,
                run_user=str(run_user) if run_user is not None else None,
                auth_port=auth_port,
                auth_forwards=auth_forwards,
                auth_host_port=auth_host_port,
                auth_guest_port=auth_guest_port,
                stop_on_exit=stop_on_exit,
                cwd=project_guest_cwd,
                git_config_text=git_config_text,
                env_values=env_values,
                gateway_controller=gateway_holder[-1] if gateway_holder else None,
                provision=reprovision,
                was_provisioned=was_provisioned,
                runtime_install=runtime_install,
                install_timeout=install_timeout,
                copy_initial_state=copy_host_credentials,
                agent_name=str(agent),
                operation=operation,
                boot_timeout=boot_timeout,
            )
            if rc == 0 and args.json:
                print(json.dumps({"vm": {"name": str(requested_name), "status": "running"}}))
            return rc

    if image is not None:
        try:
            manifest = lifecycle_warnings.local_image_manifest(image)
            if run_user is None:
                run_user = _manifest_run_user(manifest)
            if run_user is None:
                run_user = guest_setup.host_username()
            args.run_user = run_user
            if copy_host_credentials:
                _warn_initial_state_copy(str(requested_name or "new VM"))
            if git_config:
                git_config_text = guest_setup.host_git_config(project_root)
            return _start_local_image(
                args=args,
                config=config,
                image_dir=image,
                manifest=manifest,
                agent=str(agent),
                mounts=effective_mounts,
                writable_mounts=writable_mounts,
                attach=attach,
                run_user=str(run_user) if run_user is not None else None,
                auth_port=auth_port,
                auth_forwards=auth_forwards,
                auth_host_port=auth_host_port,
                auth_guest_port=auth_guest_port,
                stop_on_exit=stop_on_exit,
                cwd=project_guest_cwd,
                git_config_text=git_config_text,
                runtime_install=runtime_install,
                install_timeout=install_timeout,
                copy_initial_state=copy_host_credentials,
                env_values=env_values,
                port_forwards=port_forwards,
                operation=operation,
                gateway_config=gateway_config,
                gateway_holder=gateway_holder,
            )
        except ConfigError as exc:
            print(f"sbx: {bootstrap.redact(str(exc), env_values.values())}", file=sys.stderr)
            return 2
        except Exception as exc:  # noqa: BLE001 - keep CLI errors user-friendly.
            if isinstance(
                exc, (TimeoutError, OperationTimeoutError)
            ) and _maybe_print_boot_timeout_running_hint(
                str(requested_name) if requested_name else None, boot_timeout
            ):
                return 1
            details = bootstrap.redact(str(exc), env_values.values())
            print(f"sbx: failed to start image: {details}", file=sys.stderr)
            return 1

    if run_user is None:
        run_user = guest_setup.host_username()
    args.run_user = run_user

    temp_home_ctx = None
    provider_environment = dict(os.environ)
    provider_environment.setdefault("HOME", str(Path.home()))
    host_env = guest_setup.sanitize_forwarded_env(provider_environment.copy(), list(env_values))
    if copy_host_credentials:
        _warn_initial_state_copy(str(requested_name or "new VM"))
    else:
        temp_home_ctx = tempfile.TemporaryDirectory(prefix="sbx-no-credentials-")
        host_env = guest_setup.credential_free_env(
            Path(temp_home_ctx.name), forward_env=list(env_values)
        )
        runtime.debug(f"credential-free HOME: {temp_home_ctx.name}")

    vm = None
    try:
        vm = smolvm_preset.create_preset(
            str(agent),
            vm_name=str(requested_name) if requested_name else None,
            guest_os=requested_os,
            cpus=cpus,
            memory_mib=memory_mib,
            disk_size_mib=disk_size_mib,
            mounts=effective_mounts,
            writable_mounts=writable_mounts,
            port_forwards=parsed_port_forwards,
            boot_timeout=boot_timeout,
            install_timeout=install_timeout,
            host_env=host_env,
            start_vm=(
                lambda created_vm: _start_gateway_vm(
                    created_vm,
                    gateway_config,
                    boot_timeout,
                    gateway_holder,
                    provider_environment=provider_environment,
                )
            )
            if gateway_config is not None
            else None,
            before_provision=lambda new_vm_name: vm_metadata.claim_vm(
                new_vm_name,
                project_identity,
                str(run_user or "root"),
                created=True,
                image=smolvm_preset.base_image_dir(),
                agent=str(agent),
            ),
            run_user=str(run_user),
            env_values=env_values,
            operation=operation,
        )
        vm_name = str(vm.vm_id)
    except Exception as exc:  # noqa: BLE001 - keep CLI errors user-friendly.
        if isinstance(
            exc, (TimeoutError, OperationTimeoutError)
        ) and _maybe_print_boot_timeout_running_hint(
            str(requested_name) if requested_name else None, boot_timeout
        ):
            return 1
        details = bootstrap.redact(str(exc), env_values.values())
        print(f"sbx: failed to create preset {str(agent)!r}: {details}", file=sys.stderr)
        return 1
    finally:
        if vm is not None:
            with suppress(Exception):
                vm.close()
        if temp_home_ctx is not None:
            temp_home_ctx.cleanup()

    config_created = _maybe_write_project_config(
        args, config, vm_name=vm_name, agent=str(agent), created=True
    )
    if git_config:
        git_config_text = guest_setup.host_git_config(project_root)
    rc = _post_start_actions(
        vm_name=vm_name,
        started_now=True,
        command=LAUNCH_COMMANDS[str(agent)],
        attach=attach,
        run_user=str(run_user) if run_user is not None else None,
        auth_port=auth_port,
        auth_forwards=auth_forwards,
        auth_host_port=auth_host_port,
        auth_guest_port=auth_guest_port,
        stop_on_exit=stop_on_exit,
        cwd=project_guest_cwd,
        git_config_text=git_config_text,
        env_values=env_values,
        provision=True,
        runtime_install=runtime_install,
        install_timeout=install_timeout,
        copy_initial_state=copy_host_credentials,
        agent_name=str(agent),
        operation=operation,
        boot_prepared=True,
        gateway_controller=gateway_holder[-1] if gateway_holder else None,
        created_config=None if args.json else config_created,
        boot_timeout=boot_timeout,
    )
    if rc == 0 and args.json:
        print(json.dumps({"vm": {"name": vm_name, "status": "running"}}))
    return rc


def _confirm_destructive_action(message: str, *, force: bool) -> bool:
    if force:
        return True
    if not sys.stdin.isatty():
        print(f"sbx: refusing destructive action without --force: {message}", file=sys.stderr)
        return False
    answer = input(f"{message} [y/N] ").strip().lower()
    return answer in {"y", "yes"}


def cmd_shell(args: argparse.Namespace) -> int:
    with vm_metadata.Lifecycle() as operation:
        return _cmd_shell(args, operation)


def _cmd_shell(args: argparse.Namespace, operation: vm_metadata.Lifecycle) -> int:
    config = args.config_data
    gateway_config = getattr(args, "gateway_config", None)
    gateway_holder: list[gateway.GatewayController] = []
    project_identity = _project_identity(args, config)
    name = runtime.vm_name_from_arg_or_config(args, config, "shell")
    if name is None:
        return 2
    if gateway_config is not None:
        gateway.validate_runtime_paths(name)
    try:
        env_values = _resolve_env_selection(_sbx_config(config))
    except ConfigError as exc:
        print(f"sbx: {exc}", file=sys.stderr)
        return 2
    run_user = None if args.root else args.run_user or _cfg(config, "sbx", "run_user")
    image = lifecycle_warnings.path_from_config(_cfg(config, "sbx", "image"))
    if image is not None:
        shell_manifest = lifecycle_warnings.local_image_manifest(image)
        _warn_obsolete_manifest_fields(shell_manifest)
        if run_user is None and not args.root:
            run_user = _manifest_run_user(shell_manifest)
    if run_user is not None:
        run_user = guest_setup.validate_run_user(str(run_user))
    elif not args.root:
        run_user = guest_setup.host_username()
    project_path = args.project_path or _cfg(config, "sbx", "project_path")
    project_guest_cwd = _project_guest_cwd(project_path, explicit=args.project_path is not None)
    keep_running = bool(getattr(args, "keep_running", False))
    stop_on_exit = bool(_cfg(config, "sbx", "stop_on_exit", True)) and not keep_running
    try:
        port_forwards = _list_value(
            _sbx_config(config).get("port_forwards"), key="[sbx].port_forwards"
        )
        network.port_forwards_from_specs(port_forwards)
        memory_value = _cfg(config, "sbx", "memory")
        memory = _validate_memory(memory_value) if memory_value is not None else None
        cpus_value = _cfg(config, "sbx", "cpus")
        cpus = _validate_cpus(cpus_value) if cpus_value is not None else None
    except ConfigError as exc:
        print(f"sbx: {exc}", file=sys.stderr)
        return 2
    existing_status = _get_existing_vm_status(name)
    if existing_status is None:
        print(f"sbx: {runtime.missing_vm_message(name)}", file=sys.stderr)
        return 1
    saved_identity = vm_metadata.load_vm(name)
    claim_changes = saved_identity is not None and any(
        saved_identity.get(key) != project_identity[key] for key in ("project_root", "config_path")
    )
    if existing_status != "running" or (env_values and not args.root) or claim_changes:
        operation.lock(name)
    vm_metadata.claim_vm(
        name, project_identity, str(run_user) if run_user is not None else None, created=False
    )
    if existing_status != "running":
        try:
            _sync_existing_vm_start_config(
                name,
                None,
                writable_mounts=False,
                port_forwards=port_forwards,
                project=project_identity,
                json_output=False,
                memory=memory,
                cpus=cpus,
            )
        except ConfigError as exc:
            print(f"sbx: {exc}", file=sys.stderr)
            return 2
    else:
        sbx_cfg = _sbx_config(config)
        mounts = _list_value(sbx_cfg.get("mount"), key="[sbx].mount")
        effective_mounts = []
        if project_path is not None:
            effective_mounts.append(_same_path_mount(str(project_path)))
        effective_mounts.extend(
            mount if ":" in mount else _same_path_mount(mount) for mount in mounts
        )
        if effective_mounts:
            _warn_running_mount_drift(
                name, effective_mounts, writable_mounts=project_path is not None
            )
        _warn_running_resource_drift(name, memory=memory, cpus=cpus)
    start_rc = _start_existing_vm_if_needed(
        name,
        existing_status,
        DEFAULT_BOOT_TIMEOUT,
        gateway_config=gateway_config,
        gateway_holder=gateway_holder,
    )
    if start_rc != 0:
        return start_rc
    if gateway_config is None:
        guest_setup.sync_network_credentials(name, {})
    return _post_start_actions(
        vm_name=name,
        started_now=existing_status != "running",
        diagnostic_root=bool(args.root),
        command=None,
        attach=True,
        run_user=run_user,
        auth_port=False,
        stop_on_exit=stop_on_exit,
        cwd=None if args.root else project_guest_cwd,
        session_kind="shell",
        env_values=env_values,
        require_provisioned=False,
        gateway_controller=gateway_holder[-1] if gateway_holder else None,
        operation=operation,
    )


def cmd_stop(args: argparse.Namespace) -> int:
    config = args.config_data
    name = runtime.vm_name_from_arg_or_config(args, config, "stop")
    if name is None:
        return 2
    return _stop_gateway(name)


def cmd_remove(args: argparse.Namespace) -> int:
    config = args.config_data
    name = runtime.vm_name_from_arg_or_config(args, config, str(args.action))
    if name is None:
        return 2
    if not _confirm_destructive_action(f"Destroy VM '{name}'?", force=args.force):
        return 2
    with vm_metadata.Lifecycle() as operation:
        operation.lock(name)
        return _delete_vm(name)


def _delete_vm(vm_id: str, extra_args: Sequence[str] | None = None, *, quiet: bool = False) -> int:
    extra = list(extra_args or [])
    with suppress(gateway.GatewayLifecycleError, gateway.GatewayStateError):
        gateway.drain(vm_id)
    if guest_setup.stop_if_owned(vm_id):
        return 1
    completed = runtime.run_smolvm_capture(["sandbox", "delete", vm_id, *extra, "--json"])
    if completed is None:
        return 127
    if completed.stderr:
        print(completed.stderr, end="", file=sys.stderr)

    try:
        payload = json.loads(completed.stdout)
        failed = payload.get("data", {}).get("failed", [])
    except json.JSONDecodeError:
        # Malformed tool output cannot authorize deletion of persistent audit evidence.
        print("sbx: invalid JSON VM removal response; gateway evidence retained.", file=sys.stderr)
        if completed.stdout:
            print(completed.stdout, end="")
        return completed.returncode or 1

    if completed.returncode == 0:
        try:
            gateway.remove(vm_id)
        except gateway.GatewayStateError as exc:
            print(f"sbx: failed to clean up gateway for VM {vm_id!r}: {exc}", file=sys.stderr)
            return 1
        with suppress(ConfigError):
            vm_metadata.remove_vm(vm_id)
        if not quiet:
            print(f"Destroyed VM '{vm_id}'.")
        return 0

    if any(item.get("error") == f"VM '{vm_id}' not found" for item in failed):
        try:
            gateway.remove(vm_id)
        except gateway.GatewayStateError as exc:
            print(f"sbx: failed to clean up gateway for VM {vm_id!r}: {exc}", file=sys.stderr)
            return 1
        with suppress(ConfigError):
            vm_metadata.remove_vm(vm_id)
        if not quiet:
            print(f"VM '{vm_id}' not found; nothing to destroy.")
        return 0

    if completed.stdout:
        print(completed.stdout, end="")
    return completed.returncode


def cmd_create(args: argparse.Namespace) -> int:
    args.attach = False
    return cmd_start(args)


def cmd_recreate(args: argparse.Namespace) -> int:
    config = args.config_data
    force = args.force
    name = args.name or _cfg(config, "sbx", "name")
    if not name:
        print("sbx: recreate requires a VM name argument or [sbx].name", file=sys.stderr)
        return 2
    name = guest_setup.validate_vm_name(str(name))
    gateway_config = getattr(args, "gateway_config", None)
    if gateway_config is not None:
        gateway.validate_runtime_paths(name)

    if not _confirm_destructive_action(f"Destroy and recreate VM '{name}'?", force=force):
        return 2

    with vm_metadata.Lifecycle() as operation:
        operation.lock(str(name))
        if getattr(args, "write_config", False):
            _project_identity(args, config)  # Reject foreign ownership before destructive work.
        json_output = bool(getattr(args, "json", False))
        destroy_rc = _delete_vm(str(name), quiet=True) if json_output else _delete_vm(str(name))
        if destroy_rc != 0:
            return destroy_rc
        args.name = str(name)
        args.attach = False
        return cmd_start(args, operation=operation)


def _add_start_options(parser: argparse.ArgumentParser) -> None:
    session = parser.add_argument_group("Session")
    session.add_argument(
        "--agent", choices=AGENTS, help="Agent preset to run (default: [sbx].agent or pi)."
    )
    session.add_argument(
        "--run-user",
        help="When attaching, create/use this guest user and run the agent as that user.",
    )
    session.add_argument(
        "--env",
        action="append",
        default=None,
        metavar="KEY",
        help="Forward this host environment variable into the guest. Can be repeated.",
    )
    session.add_argument(
        "--no-attach",
        dest="attach",
        action="store_false",
        default=None,
        help="Create or start the VM but do not launch the agent.",
    )
    stop_on_exit = session.add_mutually_exclusive_group()
    stop_on_exit.add_argument(
        "--stop-on-exit",
        dest="stop_on_exit",
        action="store_true",
        default=None,
        help="Stop the VM when this sbx session exits and no other sbx sessions remain.",
    )
    stop_on_exit.add_argument(
        "--keep-running",
        dest="stop_on_exit",
        action="store_false",
        help="Keep the VM running after this sbx session exits.",
    )

    workspace = parser.add_argument_group("Workspace")
    workspace.add_argument("--mount", action="append", metavar="HOST_PATH[:GUEST_PATH]")
    workspace.add_argument(
        "--project-path",
        help="Mount this host path at the same absolute guest path as read-write.",
    )
    workspace.add_argument("--writable-mounts", action="store_true", default=None)

    resources = parser.add_argument_group("VM resources")
    resources.add_argument("--memory", type=int, metavar="MIB")
    resources.add_argument("--cpus", type=int, metavar="COUNT", help="Number of virtual CPUs.")
    resources.add_argument("--disk-size", type=int, metavar="MIB")
    resources.add_argument("--image", help="Local ready-to-run image directory.")
    resources.add_argument(
        "--boot-timeout",
        type=float,
        help="Seconds to wait for VM boot/SSH readiness (default: [sbx].boot_timeout or 60).",
    )
    resources.add_argument("--install-timeout", type=int)

    provisioning = parser.add_argument_group("Provisioning")
    provisioning.add_argument(
        "--runtime-install",
        action="append",
        default=None,
        metavar="TOOL",
        help="Install this supported runtime tool. Can be repeated and replaces config values.",
    )

    output = parser.add_argument_group("Configuration and output")
    output.add_argument(
        "--write-config",
        action="store_true",
        default=None,
        help="Create or update .sbx.toml with missing project defaults.",
    )
    output.add_argument("--json", action="store_true", default=None)
    parser.add_argument("name", nargs="?", metavar="NAME", help="Sandbox name.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sbx", description="Run coding agents inside a SmolVM sandbox."
    )
    parser.add_argument(
        "--config", help="TOML override for user defaults and the nearest ancestor .sbx.toml."
    )
    parser.add_argument(
        "--debug", action="store_true", help="Print sbx debug diagnostics to stderr."
    )
    parser.add_argument("--version", action="version", version=f"sbx {__version__}")
    sub = parser.add_subparsers(dest="action", required=True)

    run = sub.add_parser("run", help="Run an agent session in a sandbox.")
    _add_start_options(run)
    run.add_argument(
        "--reprovision",
        action="store_true",
        help="Rerun idempotent user and runtime-tool provisioning for an existing VM.",
    )
    auth_ports.add_options(run)
    run.set_defaults(func=cmd_start)

    create = sub.add_parser("create", help="Create and provision a sandbox without attaching.")
    _add_start_options(create)
    create.set_defaults(func=cmd_create)

    recreate = sub.add_parser("recreate", help="Delete a sandbox, then create it again.")
    recreate.add_argument("--force", action="store_true", help="Do not prompt for confirmation.")
    _add_start_options(recreate)
    recreate.set_defaults(func=cmd_recreate)

    for remove_name in ("remove", "rm"):
        remove = sub.add_parser(remove_name, help="Remove a sandbox.")
        remove.add_argument("name", nargs="?", help="Sandbox name. Defaults to [sbx].name.")
        remove.add_argument("--force", action="store_true", help="Do not prompt for confirmation.")
        remove.set_defaults(func=cmd_remove)

    stop = sub.add_parser("stop", help="Stop a sandbox.")
    stop.add_argument("name", nargs="?", help="Sandbox name. Defaults to [sbx].name.")
    stop.set_defaults(func=cmd_stop)

    shell = sub.add_parser("shell", help="Open a shell in a sandbox.")
    shell.add_argument(
        "--keep-running",
        action="store_true",
        help="Keep the VM running after this shell exits.",
    )
    shell.add_argument(
        "--run-user",
        help="Create/use this guest user for the shell (default: [sbx].run_user).",
    )
    shell.add_argument(
        "--project-path",
        help="Start here instead of preserving the invoking subdirectory of the project mount.",
    )
    shell.add_argument(
        "--root",
        action="store_true",
        help="Open the shell as root, ignoring [sbx].run_user.",
    )
    shell.add_argument("name", nargs="?", help="Sandbox name. Defaults to [sbx].name.")
    shell.set_defaults(func=cmd_shell)

    for list_name in ("list", "ls"):
        list_parser = sub.add_parser(list_name, help="List sandboxes.")
        list_parser.add_argument(
            "--running", action="store_true", help="List only running sandboxes."
        )
        list_parser.add_argument("--json", action="store_true", help="Print JSON.")
        list_parser.set_defaults(func=cmd_list)

    network_parser = sub.add_parser("network", help="Expert networking helpers.")
    network_sub = network_parser.add_subparsers(dest="network_action", required=True)
    forward = network_sub.add_parser(
        "forward",
        help="Forward a host TCP port to a running sandbox until Ctrl-C.",
    )
    forward.add_argument(
        "specs",
        nargs="+",
        metavar="SPEC",
        help="GUEST_PORT, HOST_PORT:GUEST_PORT, or BIND_HOST:HOST_PORT:GUEST_PORT.",
    )
    forward.add_argument("--name", help="Sandbox name or ID. Defaults to [sbx].name.")
    forward.set_defaults(func=network.cmd_forward)

    auth_port = network_sub.add_parser(
        "auth-port",
        help="Expose OAuth callback ports from a sandbox to host localhost.",
    )
    auth_ports.add_options(auth_port)
    auth_port.add_argument("name", nargs="?", help="Sandbox name or ID. Defaults to [sbx].name.")
    auth_port.add_argument(
        "--guest-port",
        type=int,
        help="Guest callback port override (requires a single profile).",
    )
    auth_port.add_argument(
        "--host-port",
        type=int,
        help="Host localhost callback port override (requires a single profile).",
    )
    auth_port.add_argument(
        "--replace",
        action="store_true",
        help="Close an existing sbx-tracked auth tunnel on this host port before exposing it.",
    )
    auth_port.set_defaults(func=network.cmd_auth_port)

    close_auth_port = network_sub.add_parser(
        "close-auth-port",
        help="Close all tracked OAuth callback tunnels for a sandbox.",
    )
    close_auth_port.add_argument(
        "name", nargs="?", help="Sandbox name or ID. Defaults to [sbx].name."
    )
    close_auth_port.set_defaults(func=network.cmd_close_auth_port)

    network_status = network_sub.add_parser(
        "status",
        help="Show sandbox networking and auth callback tunnel status.",
    )
    network_status.add_argument(
        "name", nargs="?", help="Sandbox name or ID. Defaults to [sbx].name."
    )
    network_status.add_argument(
        "--host-port",
        type=int,
        default=1455,
        help="Host auth callback port to inspect (default: 1455).",
    )
    network_status.add_argument("--json", action="store_true", help="Print JSON.")
    network_status.set_defaults(func=network.cmd_status)

    network_ui = network_sub.add_parser(
        "ui",
        help="Print the authenticated read-only gateway UI URL (contains a login token).",
        description="Print the authenticated read-only gateway UI URL (contains a login token).",
    )
    network_ui.add_argument("name", nargs="?", help="Sandbox name or ID. Defaults to [sbx].name.")
    network_ui.set_defaults(func=network.cmd_ui)

    network_diagnostics = network_sub.add_parser(
        "diagnostics",
        help="Show redacted gateway configuration and state diagnostics.",
    )
    network_diagnostics.add_argument(
        "name", nargs="?", help="Sandbox name or ID. Defaults to [sbx].name."
    )
    network_diagnostics.set_defaults(func=network.cmd_diagnostics)

    image = sub.add_parser("image", help="Advanced local image helpers.")
    image_sub = image.add_subparsers(dest="image_action", required=True)
    build_parser = image_sub.add_parser("build", help="Build the curated local image for sbx.")
    build_debian.add_arguments(build_parser)
    build_parser.set_defaults(func=cmd_image_build)

    for image_list_name in ("list", "ls"):
        list_images_parser = image_sub.add_parser(image_list_name, help="List local sbx images.")
        sbx.image.ls.add_arguments(list_images_parser)
        list_images_parser.set_defaults(func=cmd_image_ls)

    doctor = sub.add_parser("doctor", help="Run non-sudo diagnostics for the configured backend.")
    doctor.add_argument(
        "--fix",
        action="store_true",
        help="Repair safe local sbx/SmolVM bookkeeping issues found by doctor.",
    )
    doctor.set_defaults(func=cmd_doctor)

    completion = sub.add_parser("completion", help="Generate shell completion script.")
    completion.add_argument("shell", choices=SUPPORTED_SHELLS)
    completion.set_defaults(func=cmd_completion)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    os.environ.setdefault("PYTHONUNBUFFERED", "1")
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    parser = build_parser()
    args = parser.parse_args(raw_argv)
    runtime.DEBUG = bool(args.debug)
    runtime.debug(f"action: {args.action}")
    try:
        # Reject a bad value here: failing inside SmolVM's launch marks the VM as errored.
        sbx.smolvm_compat.virtio_bus()
    except ConfigError as exc:
        print(f"sbx: {exc}", file=sys.stderr)
        return 2
    if args.action in {"completion", "image"}:
        args.config_data = {}
    else:
        try:
            args.config_data = load_config(args.config)
            if getattr(args, "env", None) is not None:
                args.env = list(dict.fromkeys(guest_setup.validate_env_names(args.env)))
            # Stop/remove use saved runtime state, not the next launch's gateway policy.
            if args.func not in {cmd_stop, cmd_remove}:
                gateway_input = args.config_data
                if "network" in gateway_input:
                    if args.func is network.cmd_diagnostics:
                        # Diagnostics still describe configured policy but do not forward values.
                        gateway_input = _deep_merge(gateway_input, {"sbx": {"env": []}})
                    elif getattr(args, "env", None) is not None:
                        gateway_input = _deep_merge(gateway_input, {"sbx": {"env": args.env}})
                args.gateway_config = gateway.parse_config(gateway_input)
        except ConfigError as exc:
            print(f"sbx: {exc}", file=sys.stderr)
            return 2
    try:
        with runtime.without_stale_sudo_env():
            return args.func(args)
    except KeyboardInterrupt:
        # Shell convention: signal exits are 128 + signal number.
        return 128 + signal.SIGINT
    except ConfigError as exc:
        print(f"sbx: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
