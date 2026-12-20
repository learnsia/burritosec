# burritoSec

Rust tooling for authorized adversary simulation, incident-response exercises, and
distributed automation in isolated security-training labs. The full stack pairs
a command server with feature-gated agents that execute commands, transfer
files, and collect triage artifacts over TCP.

> **For education and authorized adversary emulation only.** These are powerful
> C2 and orchestration tools built for controlled lab environments, not hardened
> production software. Read [SECURITY.md](SECURITY.md) before running them, and
> only test systems you own or have explicit authorization to use.
>
> **Distribution status:** `0.5.0` is licensed under the [MIT License](LICENSE).
> Report security issues privately as described in [SECURITY.md](SECURITY.md).
> Third-party crates retain their own upstream licenses (see
> [Third-party crates and acknowledgments](#third-party-crates-and-acknowledgments)).

## Overview

burritoSec gives cybersecurity instructors, students, and lab operators a
single-binary server and lightweight cross-platform agents for hands-on training:

- **Two interfaces, one server (`multi_rvserver`):** an embedded HTMX web
  dashboard (`--mode web`, default `http://localhost:61180`) with live
  WebSocket updates, a custom client builder (`/build`), and a shell-only
  terminal console (`--mode cli`).
- **44 feature-gated commands (`multi_rvclient`):** pick only the capability
  groups your lab needs (`core`, `forensic`, `netscan`, `smb`, `ssh`,
  `win-forensics`) across Linux, macOS, and Windows.
- **Optional message protection (`crypto_utils`):** HMAC-SHA256
  challenge-response authentication (`--psk`) and AES-256-GCM encryption
  (`--encrypt`).
- **Portable lab demos (`demo/`):** a turnkey Docker/Podman Compose stack with
  three Linux distros, plus an `unkernel` WebAssembly Linux runner for offline
  lab environments.
- **Full web documentation:** browse the static site in `docs/index.html` and
  the complete command/API reference in `docs/features.html`.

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

## Third-party crates and acknowledgments

burritoSec builds on the work of open-source Rust projects across digital
forensics, Windows internals, networking, and cryptography. Thank you to all
of the upstream maintainers.

### Forensics, Windows, and network crates

| Crate / Project | Used for | Upstream link |
|---|---|---|
| `frnsc-amcache` | Windows `Amcache.hve` parser (`amcache` command). Vendored in `multi_APIrvclient/vendor/frnsc-amcache/` with its upstream MIT `LICENSE` and a small constructor patch. | [ForensicRS/frnsc-amcache](https://github.com/ForensicRS/frnsc-amcache) |
| `forensic-rs` | Core forensic traits and filesystem abstraction (`reg_read`, `reg_live`, `reg_analyze`, `amcache`) | [ForensicRS/forensic-rs](https://github.com/ForensicRS/forensic-rs) |
| `frnsc-hive` | Offline Windows Registry hive parser (`reg_read`, `reg_analyze`, `amcache`) | [ForensicRS/frnsc-hive](https://github.com/ForensicRS/frnsc-hive) |
| `frnsc-liveregistry-rs` | Live Windows Registry inspection (`reg_live`, Windows) | [ForensicRS/frnsc-liveregistry-rs](https://github.com/ForensicRS/frnsc-liveregistry-rs) |
| `frnsc-prefetch` | Windows Prefetch (`.pf`) parser (`prefetch`, Windows) | [ForensicRS/frnsc-prefetch](https://github.com/ForensicRS/frnsc-prefetch) |
| `mbr-forensic` | MBR and GPT partition parser (`mbr_analyze`) | [SecurityRonin/mbr-forensic](https://github.com/SecurityRonin/mbr-forensic) |
| `memexec` | Reflective in-memory PE execution (`memexec`, Windows-only; GPL-3.0) | [eddieivan01/memexec](https://github.com/eddieivan01/memexec) |
| `smolder` | SMB client library (`connect_smb`, `remote_exec`, `disconnect_smb`) | [M00NLIG7/smolder](https://github.com/M00NLIG7/smolder) |
| `windows` | Win32 API bindings for Windows builds | [microsoft/windows-rs](https://github.com/microsoft/windows-rs) |

### Core Rust crates

| Crate / Project | Used for | Upstream link |
|---|---|---|
| `tungstenite` | WebSocket server for live dashboard updates | [snapview/tungstenite-rs](https://github.com/snapview/tungstenite-rs) |
| `tokio` | Async runtime for TCP scanning, SMB, and the downloader | [tokio-rs/tokio](https://github.com/tokio-rs/tokio) |
| `reqwest` | HTTP client with rustls TLS (`downloader`) | [seanmonstar/reqwest](https://github.com/seanmonstar/reqwest) |
| `port_check` | TCP port availability check (`downloader`) | [ufoscout/port-check-rs](https://github.com/ufoscout/port-check-rs) |
| `sysinfo` | Cross-platform system and process metrics | [GuillaumeGomez/sysinfo](https://github.com/GuillaumeGomez/sysinfo) |
| `zip` | ZIP archive handling with pure-Rust bzip2 (`triage`, `collect`) | [zip-rs/zip2](https://github.com/zip-rs/zip2) |
| `clap` | Command-line argument parsing | [clap-rs/clap](https://github.com/clap-rs/clap) |
| `serde` & `serde_json` | JSON serialization for the HTTP API | [serde-rs/serde](https://github.com/serde-rs/serde), [serde-rs/json](https://github.com/serde-rs/json) |
| RustCrypto (`aes-gcm`, `sha2`, `hmac`) | Optional AES-256-GCM encryption and HMAC-SHA256 auth | [RustCrypto/AEADs](https://github.com/RustCrypto/AEADs), [RustCrypto/hashes](https://github.com/RustCrypto/hashes), [RustCrypto/MACs](https://github.com/RustCrypto/MACs) |
| `base64`, `hostname`, `rand` | File-transfer encoding, agent host tags, nonces/challenges | [rust-base64](https://github.com/marshallpierce/rust-base64), [hostname](https://github.com/svartalf/hostname), [rand](https://github.com/rust-random/rand) |

Each third-party crate retains its own upstream license; burritoSec's MIT
license applies only to burritoSec's own source code.

## AI assistance

Xiaomi Mimo was used to help when I got stuck with Rust syntax and to perform security tests. Also, I used Claude to perform a third-party 'ai security' test. :)

## Version

- [CHANGELOG.md](CHANGELOG.md): release notes and known limitations.
- `VERSION`: project-wide SemVer baseline (`0.5.0`, unreleased).

License: [MIT](LICENSE). Vendored dependencies retain their own upstream
licenses.
