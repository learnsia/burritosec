# Running burritoSec in unkernel

This runs the burritoSec demo **inside unkernel** - a real Linux kernel compiled
to WebAssembly. Both operator capabilities work in the guest:

* **Web** - `multi_rvserver --mode web` + 3 agents; the dashboard API is
  queried from inside the guest and lists the connected clients.
* **Shell only** - `multi_rvserver --mode cli` + 2 agents; the `>` console is
  driven with `clients` and `<id> exec`.

The burritoSec binaries are **aarch64/glibc** and the unkernel guest is an
**aarch64 Debian**, so they run **natively in the VM** - no emulation and no
Docker-in-Docker. (The same arm64 binaries power the Docker demo; unkernel and
arm64 Podman builds are both aarch64.)

```
demo/unkernel/
├── run.mjs      # boots the guest and runs + verifies both stacks in it
└── prepare.sh   # pulls the arm64 binaries out of the burrito-demo image
```

## Quick start

```bash
export UNKERNEL_DIR=/path/to/unkernel  # your compatible SDK checkout
export UNKERNEL_DISTRO=/path/to/compatible/debian.erofs
export BURRITO_API_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
./demo/build.sh
./demo/unkernel/prepare.sh
node demo/unkernel/run.mjs
```

The runner requires `UNKERNEL_DIR`, `UNKERNEL_DISTRO`, and `BURRITO_API_KEY`.
`UNKERNEL_KERNEL` overrides the SDK's bundled kernel path. `BURRITO_BIN_DIR`
overrides the default local `demo/unkernel/bin/`. The API key is never hardcoded
in the source; generate 32-128 hexadecimal characters (the example generator
produces 64). It is mounted as data from a user-only (`0600`) temporary file, not
interpolated into executable shell code or printed with Bash tracing. The file
is removed when boot/exec finishes, including errors.

The runner expects a local unkernel SDK checkout and a compatible Debian image;
it does not download them automatically.

You'll see the guest kernel boot, then the two capability checks:

```
===== WEB capability: GET /api/clients over bash /dev/tcp =====
HTTP/1.1 200 OK
...
{"success":true,"clients":[
  {"id":0,"agent_name":"web-debian-linux-unkernel", ...},
  {"id":1,"agent_name":"web-ubuntu-linux-unkernel", ...},
  {"id":2,"agent_name":"web-fedora-linux-unkernel", ...}]}

===== SHELL capability: drive the cli console (clients + exec) =====
ID | Agent Name | Address
-------------------------
0 | shell-debian-linux-unkernel | 127.0.0.1:40560
1 | shell-fedora-linux-unkernel | 127.0.0.1:40572
> Command 'exec id; uname -a' sent to agent 0
> [Agent 0]: uid=0(root) gid=0(root) groups=0(root)
Linux unkernel 7.3.8+ #8cb8e63d42f2 ... aarch64 GNU/Linux
```

(`-linux-unkernel` is the guest's hostname - all five agents are inside one
unkernel VM.)

## How it works

`run.mjs` uses the unkernel Node SDK:

1. `createKernel({ distro, mounts })` boots the bundled kernel with the cached
   Debian image and a 9p mount (`nodeFs`) that exposes `demo/unkernel/bin/` to
   the guest at `/mnt/burrito`.
2. One guest script (`vm.exec('/bin/bash', ...)`) copies the binaries to `/tmp`,
   starts `multi_rvserver --mode web` + 3 agents and `multi_rvserver --mode cli`
   + 2 agents, and waits for them to connect.
3. It then checks each capability **from inside the guest**:
   * the web dashboard's `/api/clients` is fetched over bash's `/dev/tcp` (the
     tiny Debian base has no `curl`), and
   * the shell console is driven through a FIFO (`/tmp/shell.in`) that a
     background holder keeps open, and its output is read back.

Doing it all in one guest script means the servers/agents only need to live for
the length of that script - no cross-call daemon persistence to manage.

## Notes

* **No guest network needed.** The stack is self-contained on the guest's
  loopback (`127.0.0.1`); the guest has no host network ("kwnet: no host
  network"). This is exactly the offline shape wanted for Chromebook labs.
* **Why Debian, not Alpine:** the binaries are glibc; Alpine is musl and won't
  run them without a separate static-musl build. Debian trixie has glibc 2.41.
* **Getting the binaries in:** `prepare.sh` extracts them from the Docker demo
  image so there's a single source of truth for the build. Any way of placing
  the two aarch64 binaries in `demo/unkernel/bin/` works.

## Making it a browser app

`run.mjs` is the headless proof. To show it in a browser tab (the unkernel
point for offline Chromebooks), wrap the same steps in a web page using the
**unkernel web SDK** (`unkernel/js/web.ts`): boot the VM, mount the binaries,
run the same guest script, and render `/api/clients` into the page plus an
xterm.js terminal for the shell console. The phantominfra M4 demo and the
adattacklab bake are existing examples of this page pattern in the repo.

Alternatively, **unkernel-compose** runs
the `demo/docker-compose.yml` stack in the browser with a ready-made UI
(dashboard tabs + shared terminal) - it just needs the `burrito-demo` images in
a registry (or baked into its data disk) to pull.
