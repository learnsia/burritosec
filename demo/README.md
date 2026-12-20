# burritoSec demo - web dashboard + shell-only C2

A self-contained, auto-connecting demo of burritoSec's **two operator
capabilities**:

* **Web** - the HTMX dashboard (browser). You open a page and the connected
  agents are already listed. This is the "first thing someone sees."
* **Shell only** - the raw C2 console in a terminal (no web server at all).
  You type at a `>` prompt and drive the agents from the command line.

Both are the **same** `multi_rvserver` binary, just run in a different mode
(`--mode web` vs `--mode cli`). Both show **multi-client** operation: several
agents connect at once, each tagged with its OS + hostname.

Everything runs from one `docker-compose.yml` that works identically on **host
Docker/Podman** and inside **unkernel** (the browser VM).

```
demo/
├── Dockerfile           # one Rust builder -> three small runtime images
├── build.sh             # stage a small build context + build the images
├── agent-entrypoint.sh  # auto-connect + auto-reconnect wrapper for agents
├── docker-compose.yml   # the stack (web by default, shell on a profile)
└── README.md            # this file
```

---

## What you get

| Service | Image base | Mode | What it shows |
|---|---|---|---|
| `server-web` | `debian:bookworm-slim` | `web` | Dashboard on **:61180** + agent listener on :61179 |
| `agent-web-debian` | `debian:bookworm-slim` | - | agent in the web client list |
| `agent-web-ubuntu` | `ubuntu:24.04` | - | agent in the web client list |
| `agent-web-fedora` | `fedora-minimal` | - | agent in the web client list |
| `server-shell` | `debian:bookworm-slim` | `cli` | Terminal console + agent listener on :61279 |
| `agent-shell-debian` | `debian:bookworm-slim` | - | agent in the shell client list |
| `agent-shell-fedora` | `fedora-minimal` | - | agent in the shell client list |

The three web agents sit on three **small, different distros**, so the
multi-client list reads as three distinct machines (the server appends each
agent's OS and hostname to its name). `fedora-minimal` is ~50 MB - a genuinely
small base.

---

## Quick start (Docker or Podman)

### 1. Build the images

```bash
./demo/build.sh
```

This stages a tiny build context (source + manifests only - it deliberately
avoids the repo's multi-GB `target/` dirs) and produces three images:

```
burrito-demo:debian   burrito-demo:ubuntu   burrito-demo:fedora
```

### 2. Start the web demo (the "first thing you see")

```bash
export BURRITO_API_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
docker compose -f demo/docker-compose.yml up -d
```

Open **http://localhost:61180** and enter your runtime `BURRITO_API_KEY`
value in the **API Key** box. Never share or commit it.

The three agents (`web-debian`, `web-ubuntu`, `web-fedora`) are **already
connected** - the dashboard's client list is populated as soon as the page
loads. Pick a client, run a command (e.g. `sysbasic` or `exec whoami`), and
watch the output stream back live over the WebSocket.

### 3. Add the shell-only demo

```bash
docker compose -f demo/docker-compose.yml --profile shell up -d
```

Attach to the shell server's console:

```bash
docker compose -f demo/docker-compose.yml attach server-shell
```

You're at the `>` prompt. Type `help` for commands, `clients` to list the two
shell agents (`shell-debian`, `shell-fedora`), then drive one:

```
> clients
ID | Agent Name | Address
-------------------------
0 | shell-debian-... | 172.x.x.x:xxxxx
1 | shell-fedora-...  | 172.x.x.x:xxxxx

> 0 exec uname -a
[Agent 0]: Linux ...
```

> **Tip:** `docker attach` forwards your keystrokes. Leave the console with
> `Ctrl-p` then `Ctrl-q` (a plain `Ctrl-c` would stop the server). If the
> prompt looks stuck, press Enter.

### Tear down

```bash
docker compose -f demo/docker-compose.yml --profile shell down   # shell stack
docker compose -f demo/docker-compose.yml down                   # web stack
./demo/build.sh clean                                            # images + context
```

---

## The shell console at a glance

Both the web server and the shell server expose the same built-in console (the
web one just *also* runs the dashboard). The common commands:

```
help                    - list every command
clients                 - list connected agents (ID | name | address)
exit                    - shut the server down

<id> exec <cmd>         - run a shell command on agent <id>
<id> sysbasic           - basic system info
<id> proc               - list processes
<id> netstats           - network interfaces + connections
<id> cat <path>         - read a file
<id> dir <path>         - list a directory
<id> download <r> <l>   - pull a file from the agent
<id> upload <r> <l>     - push a file to the agent
```

(`<id>` is the number shown by `clients`.)

---

## How the "starts automatically and connects" works

The agent binary (`multi_rvclient`) connects **once** and then either errors if
the server isn't up yet or exits when the link drops. That's not what you want
in a demo. So every agent container runs `demo/agent-entrypoint.sh` instead:

* It runs the agent and, if the agent ever exits (server not up yet, or the
  link dropped), **reconnects** after 2s.

Combined with `restart: unless-stopped`, the result is: `docker compose up`,
walk away, and the dashboard/console always shows the agents - even across
server restarts. There is nothing to click or type to "log in" the agents.

> **Why the agent retries instead of a connect-probe:** a probe that connects
> and disconnects would make the server register a throwaway client with an
> empty name (`Agent N identified as: -linux-...`). Letting the agent retry
> keeps the server's console and the dashboard clean - the only cost is a short
> "connecting..." line in each agent's own log during startup.

---

## Run it inside unkernel (the WebAssembly Linux VM)

There are two ways to run this in unkernel. The first is fully self-contained
and needs no registry:

### A. Directly in the guest (verified) - `demo/unkernel/`

The burritoSec binaries are **aarch64/glibc** and the unkernel guest is an
**aarch64 Debian**, so they run natively in the VM (no emulation, no
Docker-in-Docker). `demo/unkernel/run.mjs` boots the guest and runs **both**
stacks (web + shell) inside it, then verifies each - the dashboard API over
bash `/dev/tcp`, and the `>` console through a FIFO. Everything is on the
guest's loopback, so it's the offline shape wanted for Chromebook labs.

```bash
./demo/build.sh                 # build burrito-demo:debian (once)
./demo/unkernel/prepare.sh      # extract the arm64 binaries
node demo/unkernel/run.mjs      # boot unkernel + run burritoSec in it
```

See `demo/unkernel/README.md` for the full walkthrough and how to wrap it in
a browser page (unkernel web SDK + xterm.js).

### B. The compose stack in the browser (unkernel-compose)

`~/code-2026-12-05/unkernel-compose` runs `docker-compose.yml` inside a browser
VM with a ready-made UI (dashboard tabs + shared terminal). Because there are
no host bind-mounts, no host networking, and no `build:` sections, this demo's
`docker-compose.yml` works there unchanged - it just needs the `burrito-demo`
images reachable by name (push to a registry and set `BURRITO_REPO`, or bake
them into its data disk). unkernel runs `aarch64` and Apple Silicon Podman
builds `arm64`, so the default build matches; on an x86 host add
`--platform linux/arm64` to the `docker build` in `demo/build.sh`.

---

## Configuration

Everything is driven by environment variables - override them in your shell or
a `.env` file next to `docker-compose.yml`:

| Variable | Default | Meaning |
|---|---|---|
| `BURRITO_API_KEY` | required (no default) | Generate a random runtime dashboard API key |
| `BURRITO_REPO` | `burrito-demo` | Image path; set to a registry path for unkernel |

Each agent also reads `SERVER_HOST`, `SERVER_PORT`, `AGENT_NAME`, and an
optional `PSK` (see `demo/agent-entrypoint.sh`) - the compose file sets them.

---

## Notes

* **Ports:** dashboard `61180`, web agents `61179`, shell agents `61279`.
* **Security:** this is a teaching/demo C2. The dashboard auth is a single
  shared API key and the agent link is plain TCP (no TLS). Run it on an
  isolated lab network, not on a production host. For real deployments see
  `SECURITY.md` at the repo root.
* **Same binary, two modes:** `multi_rvserver -m web` starts the dashboard;
  `multi_rvserver -m cli` is shell-only. The agents don't change - they just
  connect to whichever server you point them at.
* **The "Build" button (custom client builder):** this compiles
  `multi_APIrvclient` from source with `cargo`, so it needs the client source
  tree **and** a Rust toolchain wherever the server runs.
  * **Docker demo: works.** The `server-web` / `server-shell` containers use the
    builder-capable `burrito-demo:server` image (`demo/Dockerfile` target
    `server`) which keeps the Rust toolchain + client source and a warmed crate
    registry, so clicking Build compiles on demand (a few seconds warm) and
    offers the binary for download. It builds for the container's own platform
    (e.g., Linux aarch64 on Apple Silicon or Linux x86_64 on x86 hosts).
  * **unkernel demo: cannot build.** The guest is an offline WebAssembly VM with
    no Rust toolchain, so compiling there isn't possible; Build returns a clear
    message. Build custom agents from a Docker/checkout run instead.
  * The tiny agent images (`debian`/`ubuntu`/`fedora`) intentionally ship only
    the two binaries to stay small - the *server* carries the toolchain.
