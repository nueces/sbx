# Manual installation on Intel macOS

Use this procedure for an sbx Intel macOS release wheel. It does not require Go, but building its cryptography dependency requires **Xcode command-line tools, Rust and OpenSSL**. Linux and Apple Silicon use upstream dependency wheels and do not need this step.

**Native validation is pending.** This recipe targets macOS 15 and Python 3.12. Cryptography removed upstream Intel macOS support in version 49; a successful local build is not a claim of upstream support or full sbx VM/network acceptance. Do not infer older macOS support from the Go worker wheel tag.

## Prerequisites (host)

Use a native Intel terminal, not an Apple Silicon/Rosetta environment. Install [uv](https://docs.astral.sh/uv/getting-started/installation/) and [Homebrew](https://brew.sh/) first. Then explicitly install the build tools:

```bash
xcode-select --install
brew install openssl@3 rust
```

Complete the Xcode installation before continuing. Do not downgrade cryptography or remove dependency/security checks if a build fails.

## Build a private local dependency wheel (host Bash)

The required version matches `pyproject.toml`. Run this block in Bash; keep this shell open for the following installation step:

```bash
set -euo pipefail
test "$(uname -s)/$(uname -m)" = Darwin/x86_64
xcode-select -p
rustc --version
export OPENSSL_DIR="$(brew --prefix openssl@3)"
"$OPENSSL_DIR/bin/openssl" version
export OPENSSL_STATIC=1
export MACOSX_DEPLOYMENT_TARGET="$(sw_vers -productVersion | awk -F. '{print $1 ".0"}')"
mkdir -p "$HOME/.cache/sbx"
SBX_CRYPTOGRAPHY_WHEELHOUSE=$(mktemp -d "$HOME/.cache/sbx/cryptography.XXXXXX")
uvx --python 3.12 --from pip pip wheel --no-cache-dir --no-deps \
  --no-binary cryptography --wheel-dir "$SBX_CRYPTOGRAPHY_WHEELHOUSE" cryptography==50.0.2
wheels=("$SBX_CRYPTOGRAPHY_WHEELHOUSE"/cryptography-*.whl)
test "${#wheels[@]}" -eq 1 && test -s "${wheels[0]}"
export SBX_CRYPTOGRAPHY_WHEEL="${wheels[0]}"
printf 'Local dependency wheel: %s\n' "$SBX_CRYPTOGRAPHY_WHEEL"
```

OpenSSL is linked statically so the result must not require Homebrew's OpenSSL libraries at runtime. The deployment target follows the build host; this wheel is local to that environment, not an artifact to redistribute or copy to an older OS. The first build downloads source/build dependencies, and uv may obtain Python 3.12 if needed. Only cryptography is built from source; no dependency version is relaxed.

## Install sbx (same host shell)

Use the **Intel** sbx wheel URL from the intended GitHub release, with the local override. This is the shape of the command; replace the URL placeholder before running it:

```text
uv tool install --no-build --with "${SBX_CRYPTOGRAPHY_WHEEL:?}" <sbx-intel-wheel-URL>
```

The generated Intel command in the release README uses this form. The required variable stops an unprepared command before invoking uv. `--no-build` makes other missing dependency wheels fail rather than silently compiling them.

Installing cryptography into a separate virtual environment is not enough: uv tools have isolated environments. `--with` selects this exact local wheel while preserving sbx's cryptography version requirement. Use the same override on a fresh installation or upgrade that needs to resolve the dependency again. Build a new local wheel when the cryptography pin changes.

Check the installed tools:

```bash
sbx --version
mitmdump --version
sbx doctor
```

A failed build, metadata mismatch, or startup check is a blocker: retain the command output and Python/Rust/OpenSSL/macOS versions. Do not skip Intel checks, alter pins or enable an implicit source fallback. The sbx project does not upload, publish or vendor this dependency wheel.

## Cleanup

After a successful installation, uv's tool environment contains its own installed copy. You may remove the private wheel and its directory, but you will need to build it again for a later installation. Remove only the exact directory printed/created above; do not delete a shared cache directory wholesale. Unset `SBX_CRYPTOGRAPHY_WHEEL`, `OPENSSL_DIR`, `OPENSSL_STATIC` and `MACOSX_DEPLOYMENT_TARGET` when finished.

See [dependency policy](dependency-upgrade.md) and [gateway support](rootless-network-gateway.md#support-and-prerequisites) for separate security and runtime gates.
