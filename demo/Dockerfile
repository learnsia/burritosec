# demo/Dockerfile - burritoSec demo image: one binary pair, many small distros.
#
# What this builds:
#   multi_rvserver  - the C2 server (runs in --mode web = dashboard, or
#                     --mode cli = shell-only console)
#   multi_rvclient  - the agent that connects to the server
#
# Design (same shape as tests/Dockerfile.distro):
#   stage "builder"  compiles BOTH binaries ONCE on Linux (shared, cached)
#   target "debian"   runtime on debian:bookworm-slim   (server + agent)
#   target "ubuntu"   runtime on ubuntu:24.04           (agent)
#   target "fedora"   runtime on fedora-minimal         (agent)
#
# Every runtime target carries BOTH binaries plus agent-entrypoint.sh, so the
# same image can be the server OR an agent - compose just picks the role by
# overriding the command/entrypoint. Three different small bases give three
# visually distinct agents in the multi-client list (the server tags each agent
# name with its OS + hostname).
#
# Build context is the small staged dir demo/.buildctx (source + manifests +
# the one vendored path crate). NEVER the repo root: the repo's target/ dirs
# are >1.3 GB and must not ride along. See demo/build.sh.
#
#   ./demo/build.sh                 # stages the context and builds all images
#
# The maintained ZIP writer uses a pure-Rust bzip2 backend. Neither image
# component links a system libbz2; runtime needs only glibc/libgcc plus Bash
# for the demo's reconnect wrapper.
#
# GOTCHA (glibc baseline): a Linux binary built on a NEW glibc will not run on
# a base with an OLDER glibc ("version GLIBC_x.y not found"). The default
# rust:1.95 image is Debian trixie (glibc 2.41), so its output needs glibc >=
# 2.39 and dies on debian:bookworm-slim (2.36). We therefore build on
# rust:1.95-bookworm (glibc 2.36) - the OLDEST glibc we want to support - so
# the same binaries run on every small base below (bookworm-slim 2.36,
# ubuntu:24.04 2.39, fedora-minimal 2.41). Build low, run high.

ARG BUILDER_IMAGE=rust:1.95-bookworm

# ---------------------------------------------------------------------
# Stage 1: compile both components for Linux (shared by all runtimes)
# ---------------------------------------------------------------------
FROM ${BUILDER_IMAGE} AS builder

WORKDIR /build

# Path dependencies first (crypto_utils is referenced as ../crypto_utils by
# both components; multi_APIrvclient/vendor holds the frnsc-amcache path crate).
COPY crypto_utils/ crypto_utils/
COPY multi_APIrvserver/ multi_APIrvserver/
COPY multi_APIrvclient/ multi_APIrvclient/

# --locked: build exactly what Cargo.lock pins (deterministic builds).
RUN cargo build --release --locked --manifest-path multi_APIrvserver/Cargo.toml
RUN cargo build --release --locked --manifest-path multi_APIrvclient/Cargo.toml

# Collect the binaries in one flat dir so the runtime stages can COPY them.
RUN mkdir -p /out \
    && cp multi_APIrvserver/target/release/multi_rvserver /out/ \
    && cp multi_APIrvclient/target/release/multi_rvclient /out/ \
    && strip /out/multi_rvserver /out/multi_rvclient 2>/dev/null || true

# ---------------------------------------------------------------------
# Runtime image builder (shared layout, different base).
# Both binaries + the agent auto-reconnect wrapper land in /app.
# ---------------------------------------------------------------------

FROM debian:bookworm-slim AS debian
RUN apt-get update \
    && apt-get install -y --no-install-recommends bash ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /out/ /app/
COPY demo/agent-entrypoint.sh /app/agent-entrypoint.sh
RUN chmod +x /app/agent-entrypoint.sh \
    && chown -R 65532:65532 /app
USER 65532:65532
ENV PATH="/app:${PATH}"
# Agent TCP 61179 (web) / 61279 (shell); HTTP dashboard 61180 (web mode).
EXPOSE 61179 61279 61180

FROM ubuntu:24.04 AS ubuntu
RUN apt-get update \
    && apt-get install -y --no-install-recommends bash ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /out/ /app/
COPY demo/agent-entrypoint.sh /app/agent-entrypoint.sh
RUN chmod +x /app/agent-entrypoint.sh \
    && chown -R 65532:65532 /app
USER 65532:65532
ENV PATH="/app:${PATH}"
EXPOSE 61179 61279 61180

# fedora-minimal is the smallest of the three (~50 MB) - a nice "small distro"
# agent. bash + ca-certificates are all that's needed at runtime.
FROM fedora-minimal AS fedora
RUN microdnf install -y bash ca-certificates \
    && microdnf clean all \
    && rm -rf /var/cache/dnf /var/cache/yum
WORKDIR /app
COPY --from=builder /out/ /app/
COPY demo/agent-entrypoint.sh /app/agent-entrypoint.sh
RUN chmod +x /app/agent-entrypoint.sh \
    && chown -R 65532:65532 /app
USER 65532:65532
ENV PATH="/app:${PATH}"
EXPOSE 61179 61279 61180

# ---------------------------------------------------------------------
# Stage 2c: builder-capable SERVER runtime.
# ---------------------------------------------------------------------
# The small runtimes above ship only the two binaries - great for agents, but
# the dashboard's "Build" button compiles multi_APIrvclient on demand, which
# needs a Rust toolchain AND the client source. This target keeps both (it is
# the builder stage: rust:1.95-bookworm + source under /build) and adds the
# prebuilt server binary, so `cargo build` works when an operator clicks Build.
#
# `cargo fetch` warms the crate registry into the image so builds work without
# re-downloading (and offline once cached). The server finds the client source
# via CLIENT_SRC_DIR.
FROM builder AS server
RUN cargo fetch --manifest-path multi_APIrvclient/Cargo.toml
COPY --from=builder /out/multi_rvserver /usr/local/bin/multi_rvserver
ENV CLIENT_SRC_DIR=/build/multi_APIrvclient
ENV PATH="/usr/local/bin:${PATH}"
WORKDIR /build/multi_APIrvserver
EXPOSE 61179 61279 61180
