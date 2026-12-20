# burritoSec

Rust tooling for authorized adversary simulation and distributed automation in
isolated security-training labs. The full stack pairs a command server with
agents that execute commands and transfer files over TCP.

> **Lab-only research source.** These are powerful C2/orchestration tools, not
> a hardened production deployment. Read [SECURITY.md](SECURITY.md) before
> running them. Only test systems you own or have explicit authorization to use.
>
> **Distribution status:** `0.5.0` is the first unified, unreleased development
> baseline, licensed under the [MIT License](LICENSE). Report security issues
> privately as described in [SECURITY.md](SECURITY.md). Vendored dependency
> licenses apply only to their respective upstream crates.

## Quick demo (Docker or Podman Compose)

The turnkey stack starts the web server and three automatically connecting
Linux agents on separate, non-host networks. Use a generated API key, not an
example value from the repository:

```bash
export BURRITO_API_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
docker compose -f demo/docker-compose.yml up -d
```

Open **http://localhost:61180** and enter your `BURRITO_API_KEY` value. The
client list should show the three agents. To also run the shell-only profile:

```bash
docker compose -f demo/docker-compose.yml --profile shell up -d
docker compose -f demo/docker-compose.yml attach server-shell
```

Set the key in your shell or an ignored `demo/.env`; never commit it. See
[demo/README.md](demo/README.md) for Podman, image builds, unkernel and teardown.

## Build from source

Use rustup with the repository-pinned toolchain in `rust-toolchain.toml`
(currently Rust 1.95.0). On macOS where Homebrew also provides Rust, put
rustup's shims first or use `./scripts/cargo.sh` in place of `cargo`; the helper
selects matching Cargo/rustc/rustdoc paths without changing global defaults.
The components are separate Cargo projects, not a workspace. Keep their lockfiles.

```bash
cargo build --locked --manifest-path multi_APIrvserver/Cargo.toml
cargo build --locked --manifest-path multi_APIrvclient/Cargo.toml
cargo build --locked --manifest-path crypto_utils/Cargo.toml
# Optional lab-only downloader (downloads and executes an HTTP payload):
cargo build --locked --manifest-path downloader/Cargo.toml
```

On macOS/Linux the server/client executables are named `multi_rvserver` and
`multi_rvclient`, despite their source-directory names. Windows builds use the
corresponding `.exe` extension. `make` dispatches to the platform Makefiles.

To exercise the client build groups without compiling all optional crates:

```bash
cargo build --locked --no-default-features --features core --manifest-path multi_APIrvclient/Cargo.toml
cargo build --locked --no-default-features --features 'core,forensic,ssh' --manifest-path multi_APIrvclient/Cargo.toml
```

## Run the local web lab

Generate a high-entropy runtime API key and a pre-shared key. Bind to loopback
for this single-host exercise. The examples below leave both keys in your shell;
do not paste their values into shared logs or command listings.

```bash
export API_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export BURRITO_PSK="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"

./multi_APIrvserver/target/debug/multi_rvserver \
  -i 127.0.0.1 --port 61179 -m web -s local-lab --webport 61180 \
  --api-key "$API_KEY" --psk "$BURRITO_PSK" --encrypt
```

In another terminal with the same variables exported:

```bash
./multi_APIrvclient/target/debug/multi_rvclient \
  -i 127.0.0.1 --port 61179 --agent local-agent --psk "$BURRITO_PSK" --encrypt
```

Open http://localhost:61180 and enter `API_KEY`. Select the agent and run `pwd`
or `sysbasic`. `--encrypt` protects messages with AES-GCM; the optional PSK
challenge/response is not a substitute for a complete authenticated TLS
deployment. The transport also supports the older unauthenticated/unencrypted
mode for historical compatibility. **Do not expose either mode to an untrusted
network.** Agent and HTTP listeners share the requested `-i` address in the
current server implementation; these examples keep both on loopback.

`--version` reports the version embedded from Cargo, not a hand-maintained CLI
string. `/api/help` also includes a `version` field (API-key authenticated).

## The 16 core commands

Commands are text framed by a trailing null byte (`\0`) over TCP. One command
is dispatched to an agent at a time.

| Command | What it does |
|---|---|
| `exec` | Run a shell command (bash on Unix, cmd on Windows) |
| `pwd` | Print the current working directory |
| `setcwd` | Change working directory |
| `cat` | Read a file |
| `rm` | Remove a file |
| `dir` | List directory contents |
| `mkdir` | Create a directory |
| `rmdir` | Remove a directory |
| `movefile` | Move or rename a file |
| `movedir` | Move a directory recursively |
| `sysbasic` | Basic system information |
| `sysdetails` | More detailed system information |
| `proc` | List processes |
| `kproc` | Kill a process |
| `env` | Show environment variables (may expose secrets) |
| `upload` / `download` | Transfer files, including base64 upload content |

The full client has additional, feature-gated forensic, network-scanning and
remote-execution commands. These are for controlled labs only. The downloader
is a persistence/dropper research fixture; it is not a safe self-update
mechanism.

## How the code fits together

```text
Browser / HTTP API ──> multi_APIrvserver ──TCP (\\0 framed)──> multi_APIrvclient
                              │
                              └── shared client/pending-request state
```

- `multi_APIrvserver/src/main.rs` is the HTTP/WebSocket and agent listener.
  Per-client reader threads deliver results to pending synchronous API requests.
  Static dashboard files are embedded at compile time with `include_str!`.
- `multi_APIrvclient/src/commands/` contains the core and optional command
  implementations. The root module still contains some older helper code.
- `crypto_utils/` contains challenge/HMAC and authenticated message encryption
  helpers; its presence does not establish a secure deployment by itself.
- `downloader/` is an optional HTTP-download/execute lab fixture.
- `demo/` contains portable container and unkernel demonstrations.

### A beginner's guide to the protocol

The listener accepts an agent connection and spawns a thread to read its
responses. An agent identifies itself, then the operator sends a command.
The server saves a channel sender under a pending request, sends the command,
and waits for the channel receiver with a timeout. When the agent replies,
the reader thread sends the result through that channel. The browser also
receives a WebSocket event so multiple operators can see live activity.

`Arc<Mutex<...>>` shares mutable state between threads; a mutex allows one
thread to modify the protected value at a time. Keep locks short, and never
hold one while waiting for network traffic or a command result.

## Validation

```bash
cargo test --locked --manifest-path multi_APIrvserver/Cargo.toml
cargo test --locked --manifest-path multi_APIrvclient/Cargo.toml
cargo test --locked --manifest-path crypto_utils/Cargo.toml
cargo test --locked --manifest-path downloader/Cargo.toml
```

## AI assistance

Xiaomi Mimo was used to help when I got stuck with Rust syntax and to perform security tests. Also, I used Claude to perform a third-party 'ai security' test. :)

## Version

- [CHANGELOG.md](CHANGELOG.md): release notes and known limitations.
- `VERSION`: project-wide SemVer baseline (`0.5.0`, unreleased).

License: [MIT](LICENSE). Vendored dependencies retain their own upstream
licenses.
