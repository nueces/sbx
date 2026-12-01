import platform
import subprocess
import sys
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class CustomBuildHook(BuildHookInterface):
    def initialize(self, version: str, build_data: dict[str, object]) -> None:
        if self.target_name != "wheel":
            return
        targets = {
            ("linux", "x86_64"): ("linux-amd64", "linux_x86_64"),
            ("darwin", "x86_64"): ("darwin-amd64", "macosx_12_0_x86_64"),
            ("darwin", "arm64"): ("darwin-arm64", "macosx_12_0_arm64"),
        }
        host = (sys.platform, platform.machine().lower())
        if host not in targets:
            raise RuntimeError(f"unsupported gateway build host: {host}")
        worker, tag = targets[host]
        root = Path(self.root)
        subprocess.run(
            ["bash", str(root / "gateway/scripts/build_release_artifacts.sh")], check=True
        )
        build_data["pure_python"] = False
        build_data["tag"] = f"py3-none-{tag}"
        assets = [f"bin/sbx-gateway-{worker}"] + [
            f"mediator/{name}"
            for name in (
                "launch.py",
                "hardening.py",
                "sbx_gateway_mediator.py",
                "sbx_gateway_web.py",
            )
        ]
        build_data["force_include"] = {
            str(root / "src/sbx/gateway_runtime" / asset): f"sbx/gateway_runtime/{asset}"
            for asset in assets
        }
