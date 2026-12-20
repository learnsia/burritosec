#!/usr/bin/env bash
# prepare.sh - pull the aarch64 burritoSec binaries out of the Docker demo
# image so the unkernel guest can run them (unkernel's guest is aarch64, and
# the demo images are arm64 - the same binaries run in both).
#
# Run ./demo/build.sh first (it builds burrito-demo:debian), then this.
# Output: demo/unkernel/bin/{multi_rvserver,multi_rvclient}
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMAGE="${BURRITO_IMAGE:-burrito-demo:debian}"

if docker info >/dev/null 2>&1; then ENGINE=docker
elif podman info >/dev/null 2>&1; then ENGINE=podman
else echo "ERROR: no docker/podman daemon (start: podman machine start)" >&2; exit 1; fi

echo "Extracting arm64 binaries from ${IMAGE} ..."
mkdir -p "$HERE/bin"
cid="$("$ENGINE" create "$IMAGE")"
"$ENGINE" cp "$cid:/app/multi_rvserver" "$HERE/bin/multi_rvserver"
"$ENGINE" cp "$cid:/app/multi_rvclient" "$HERE/bin/multi_rvclient"
"$ENGINE" rm "$cid" >/dev/null
chmod +x "$HERE/bin/multi_rvserver" "$HERE/bin/multi_rvclient"
file "$HERE/bin/multi_rvserver"
echo "Done. Now: node demo/unkernel/run.mjs"
