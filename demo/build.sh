#!/usr/bin/env bash
# demo/build.sh - stage a small image build context and build the demo images.
#
# Why staging: the repo's target/ dirs are >1.3 GB. Copying the repo root as a
# Docker build context drags all of that in and makes every build huge/slow.
# So we copy ONLY what compiles the binaries (source + manifests + the one
# vendored path crate + the agent entrypoint) into demo/.buildctx, and build
# from there. Same pattern as tests/run_distro_tests.sh.
#
# Usage:
#   ./demo/build.sh                 # build all three images (debian, ubuntu, fedora)
#   ./demo/build.sh debian          # build just one
#   ./demo/build.sh deploy          # build all + bundle a web deployment in demo/deploy/
#   ./demo/build.sh clean           # remove images + the staged context + the deploy bundle
#
# Output images (one shared builder stage, three small runtime bases):
#   burrito-demo:debian   debian:bookworm-slim   (server + agents)
#   burrito-demo:ubuntu   ubuntu:24.04           (agents)
#   burrito-demo:fedora   fedora-minimal         (agents)
set -euo pipefail

DEMO_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$DEMO_DIR/.." && pwd)"
CTX_DIR="$DEMO_DIR/.buildctx"
DEPLOY_DIR="$DEMO_DIR/deploy"
IMAGE_REPO="${BURRITO_REPO:-burrito-demo}"
TARGET="${1:-all}"

# Pick a container engine. Prefer docker if it answers; otherwise podman.
if docker info >/dev/null 2>&1; then
    ENGINE="docker"
elif podman info >/dev/null 2>&1; then
    ENGINE="podman"
else
    echo "ERROR: neither 'docker' nor 'podman' has a reachable daemon." >&2
    echo "       (On this Mac, start it with: podman machine start)" >&2
    exit 1
fi
echo "Using container engine: $ENGINE"

clean() {
    echo "Removing demo images + staged context + deploy bundle..."
    for tag in server debian ubuntu fedora; do
        "$ENGINE" rmi -f "${IMAGE_REPO}:${tag}" 2>/dev/null || true
    done
    rm -rf "$CTX_DIR" "$DEPLOY_DIR"
    echo "Clean complete."
}

if [ "$TARGET" = "clean" ]; then
    clean
    exit 0
fi

# ----------------------------------------------------------------------
# Stage the build context: source + manifests only (no target/ dirs).
# ----------------------------------------------------------------------
stage_context() {
    echo "Staging build context in $CTX_DIR (source + manifests only)"
    rm -rf "$CTX_DIR"
    mkdir -p "$CTX_DIR/crypto_utils" \
             "$CTX_DIR/multi_APIrvserver" \
             "$CTX_DIR/multi_APIrvclient" \
             "$CTX_DIR/demo"

    cp -R "$PROJECT_ROOT/crypto_utils/src" "$CTX_DIR/crypto_utils/src"
    cp "$PROJECT_ROOT/crypto_utils/Cargo.toml" "$CTX_DIR/crypto_utils/"
    cp "$PROJECT_ROOT/crypto_utils/Cargo.lock" "$CTX_DIR/crypto_utils/"

    cp -R "$PROJECT_ROOT/multi_APIrvserver/src" "$CTX_DIR/multi_APIrvserver/src"
    cp -R "$PROJECT_ROOT/multi_APIrvserver/static" "$CTX_DIR/multi_APIrvserver/static"
    cp "$PROJECT_ROOT/multi_APIrvserver/Cargo.toml" "$CTX_DIR/multi_APIrvserver/"
    cp "$PROJECT_ROOT/multi_APIrvserver/Cargo.lock" "$CTX_DIR/multi_APIrvserver/"

    cp -R "$PROJECT_ROOT/multi_APIrvclient/src" "$CTX_DIR/multi_APIrvclient/src"
    cp -R "$PROJECT_ROOT/multi_APIrvclient/vendor" "$CTX_DIR/multi_APIrvclient/vendor"
    cp "$PROJECT_ROOT/multi_APIrvclient/Cargo.toml" "$CTX_DIR/multi_APIrvclient/"
    cp "$PROJECT_ROOT/multi_APIrvclient/Cargo.lock" "$CTX_DIR/multi_APIrvclient/"

    # The Dockerfile COPYs demo/agent-entrypoint.sh into the runtime images.
    cp "$DEMO_DIR/agent-entrypoint.sh" "$CTX_DIR/demo/agent-entrypoint.sh"

    echo "Build context staged ($(du -sh "$CTX_DIR" | cut -f1))"
}

# ----------------------------------------------------------------------
# Build one runtime target. All targets share the cached "builder" stage, so
# the Rust compile happens once even when building all three.
# ----------------------------------------------------------------------
build_one() {
    local tag="$1"
    echo ""
    echo "===== building ${IMAGE_REPO}:${tag} (target=$tag) ====="
    "$ENGINE" build \
        -f "$DEMO_DIR/Dockerfile" \
        --target "$tag" \
        -t "${IMAGE_REPO}:${tag}" \
        "$CTX_DIR"
    echo "===== built ${IMAGE_REPO}:${tag} ====="
}

stage_context

# ----------------------------------------------------------------------
# Bundle a web deployment: everything a remote host needs to run the web
# dashboard stack, in one directory you can copy anywhere.
#
#   demo/deploy/
#   ├── burrito-demo-images.tar   # all four images (docker save / podman save)
#   ├── docker-compose.yml        # the web stack (shell profile stays opt-in)
#   ├── deploy.sh                 # load images + start the stack on the target
#   └── README.md                 # how to use the bundle
#
# Why save images instead of just shipping the compose file: the target host
# may not be able to reach a registry (air-gapped lab networks are the norm
# for this project). `save`/`load` moves the images as plain tar files.
# ----------------------------------------------------------------------
make_deploy_bundle() {
    echo ""
    echo "===== bundling web deployment in $DEPLOY_DIR ====="
    rm -rf "$DEPLOY_DIR"
    mkdir -p "$DEPLOY_DIR"

    # One tar with all four images (shared layers are stored once).
    echo "Saving images to burrito-demo-images.tar (this can take a minute)..."
    "$ENGINE" save -o "$DEPLOY_DIR/burrito-demo-images.tar" \
        "${IMAGE_REPO}:server" \
        "${IMAGE_REPO}:debian" \
        "${IMAGE_REPO}:ubuntu" \
        "${IMAGE_REPO}:fedora"

    cp "$DEMO_DIR/docker-compose.yml" "$DEPLOY_DIR/docker-compose.yml"

    # deploy.sh runs ON THE TARGET HOST: load the images, start the web stack.
    cat > "$DEPLOY_DIR/deploy.sh" << 'DEPLOY_EOF'
#!/usr/bin/env bash
# deploy.sh - load the burritoSec images and start the web dashboard stack.
# Run this on the target host, from inside this directory.
set -euo pipefail

cd "$(dirname "$0")"

# Pick a container engine, same as demo/build.sh does.
if docker info >/dev/null 2>&1; then
    ENGINE="docker"
elif podman info >/dev/null 2>&1; then
    ENGINE="podman"
else
    echo "ERROR: neither 'docker' nor 'podman' has a reachable daemon." >&2
    exit 1
fi
echo "Using container engine: $ENGINE"

echo "Loading images (burrito-demo-images.tar)..."
"$ENGINE" load -i burrito-demo-images.tar

echo "Starting the web stack..."
"$ENGINE" compose -f docker-compose.yml up -d

echo ""
echo "Web dashboard: http://localhost:61180  (API key: your runtime BURRITO_API_KEY)"
echo "Agents connect automatically - refresh the page to see them."
DEPLOY_EOF
    chmod +x "$DEPLOY_DIR/deploy.sh"

    cat > "$DEPLOY_DIR/README.md" << 'README_EOF'
# burritoSec web deployment bundle

Everything needed to run the burritoSec **web dashboard** on another host,
with no registry access required.

| File | What it is |
|---|---|
| `burrito-demo-images.tar` | the four container images (server + 3 agents) |
| `docker-compose.yml` | the web stack (server + 3 auto-connecting agents) |
| `deploy.sh` | loads the images and starts the stack |

## Deploy

```bash
./deploy.sh
```

Then open **http://localhost:61180** and enter the API key
Export a random `BURRITO_API_KEY` before running `deploy.sh`, then enter
that value in the dashboard. The agents connect automatically.

## Requirements

Docker or Podman with a compose plugin, on Linux/arm64 or x86_64 (set
`--platform linux/arm64` in `demo/build.sh` when building on x86 for an
arm64 target).

## Stop

```bash
docker compose -f docker-compose.yml down   # or: podman compose ...
```
README_EOF

    echo "===== deploy bundle ready: $DEPLOY_DIR ====="
    du -sh "$DEPLOY_DIR" | sed 's/^/    /'
}

if [ "$TARGET" = "all" ]; then
    build_one server
    build_one debian
    build_one ubuntu
    build_one fedora
elif [ "$TARGET" = "deploy" ]; then
    build_one server
    build_one debian
    build_one ubuntu
    build_one fedora
    make_deploy_bundle
else
    build_one "$TARGET"
fi

echo ""
echo "Done. Images:"
"$ENGINE" images "${IMAGE_REPO}" --format '  {{.Repository}}:{{.Tag}}  {{.Size}}' 2>/dev/null \
    || "$ENGINE" images | grep "${IMAGE_REPO}" || true
echo ""
echo "Next:  docker compose -f demo/docker-compose.yml up -d"
echo "       open http://localhost:61180  (enter your runtime BURRITO_API_KEY value)"
