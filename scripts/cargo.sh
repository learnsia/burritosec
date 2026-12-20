#!/usr/bin/env bash
# Run Cargo with this checkout's Rust toolchain, even when Homebrew's rustc
# is earlier on PATH. Do not change the user's default toolchain or identity.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
if ! TOOLCHAIN="$(rustup show active-toolchain | awk '{print $1}')"; then
    echo 'Install rustup and the toolchain pinned by rust-toolchain.toml' >&2
    exit 1
fi
if [ -z "$TOOLCHAIN" ]; then
    echo 'No Rust toolchain selected for this checkout' >&2
    exit 1
fi
# Explicit absolute paths prevent brew's rustc shim from selecting a different
# compiler/sysroot than Cargo, particularly for cross-compilation targets.
export RUSTC="$(rustup which --toolchain "$TOOLCHAIN" rustc)"
export RUSTDOC="$(rustup which --toolchain "$TOOLCHAIN" rustdoc)"
exec rustup run "$TOOLCHAIN" cargo "$@"
