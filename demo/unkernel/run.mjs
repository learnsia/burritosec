// run.mjs - boot burritoSec INSIDE an unkernel (WebAssembly Linux) guest and
// prove both operator capabilities run there:
//
//   * WEB  : multi_rvserver --mode web  + 3 agents  -> dashboard API checked
//   * SHELL: multi_rvserver --mode cli  + 2 agents  -> cli console driven
//
// The burritoSec binaries are aarch64/glibc; the unkernel guest is an aarch64
// Debian, so they run natively in the VM (no emulation, no Docker-in-Docker).
// Host files are exposed to the guest through a 9p mount (nodeFs).
//
// Everything is done from ONE guest script so the servers/agents only need to
// live for the length of that script - no cross-call daemon persistence. The
// web dashboard is queried from inside the guest over bash's /dev/tcp (the
// tiny Debian base has no curl), and the shell console is driven through a
// FIFO that a background holder keeps open.
//
//   node demo/unkernel/run.mjs
//
// This is the headless verification. For a browser UI, wrap the same calls in
// a web page using the unkernel web SDK (see demo/README.md).
import { pathToFileURL, fileURLToPath } from 'node:url';
import { resolve, join } from 'node:path';
import { tmpdir } from 'node:os';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';

const UNKERNEL_DIR = process.env.UNKERNEL_DIR;
const DISTRO = process.env.UNKERNEL_DISTRO;
const API_KEY = process.env.BURRITO_API_KEY;
if (!UNKERNEL_DIR || !DISTRO || !API_KEY) {
  throw new Error('Set UNKERNEL_DIR, UNKERNEL_DISTRO and a random BURRITO_API_KEY before running');
}
if (!/^[a-fA-F0-9]{32,128}$/.test(API_KEY)) {
  throw new Error('BURRITO_API_KEY must be 32-128 hexadecimal characters');
}
const KERNEL = process.env.UNKERNEL_KERNEL || resolve(UNKERNEL_DIR, 'vendor/build/bundle/unkernel.wasm');
const BIN = process.env.BURRITO_BIN_DIR || fileURLToPath(new URL('./bin/', import.meta.url));
// The SDK checkout and its compatible guest image are supplied by the
// caller. No private machine paths or credentials are embedded in source.
const { createKernel, nodeFs } = await import(pathToFileURL(resolve(UNKERNEL_DIR, 'js/node.ts')).href);

// A shell-variable reference, not the API key's value. The key travels as
// mounted file data and never becomes part of this executable guest script.
const KEY_REF = '$' + '{API_KEY}';

// The guest program: start both stacks, wait, then report each capability.
const GUEST = String.raw`
cd /tmp
cp /mnt/burrito/multi_rvserver /mnt/burrito/multi_rvclient /tmp/
chmod +x /tmp/multi_rvserver /tmp/multi_rvclient
API_KEY="$(cat /mnt/burrito-runtime/api-key)"

echo "===== [web] starting multi_rvserver --mode web + 3 agents ====="
/tmp/multi_rvserver -i 0.0.0.0 --port 61179 --webport 61180 -m web -s webdemo --api-key "${KEY_REF}" > /tmp/server-web.log 2>&1 &
sleep 4
for n in web-debian web-ubuntu web-fedora; do
  /tmp/multi_rvclient -i 127.0.0.1 --port 61179 --agent "$n" > "/tmp/agent-$n.log" 2>&1 &
done

echo "===== [shell] starting multi_rvserver --mode cli + 2 agents ====="
mkfifo /tmp/shell.in
sleep 180 > /tmp/shell.in &          # hold the console stdin open (no EOF)
/tmp/multi_rvserver -i 0.0.0.0 --port 61279 -m cli -s shelldemo --api-key "${KEY_REF}" < /tmp/shell.in > /tmp/server-shell.log 2>&1 &
sleep 3
for n in shell-debian shell-fedora; do
  /tmp/multi_rvclient -i 127.0.0.1 --port 61279 --agent "$n" > "/tmp/agent-$n.log" 2>&1 &
done

echo "===== waiting for agents to connect (slow WASM guest) ====="
sleep 30

echo ""
echo "===== WEB capability: GET /api/clients over bash /dev/tcp ====="
for try in 1 2 3 4 5; do
  exec 3<>/dev/tcp/127.0.0.1/61180 || { sleep 5; continue; }
  printf 'GET /api/clients HTTP/1.0\r\nHost: unkernel\r\nX-API-Key: ${KEY_REF}\r\nConnection: close\r\n\r\n' >&3
  cat <&3
  exec 3>&- 3<&- 2>/dev/null
  break
done

echo ""
echo "===== SHELL capability: drive the cli console (clients + exec) ====="
echo "clients" > /tmp/shell.in
sleep 3
echo "0 exec id; uname -a" > /tmp/shell.in
sleep 3
echo "--- server --mode cli console output ---"
cat /tmp/server-shell.log

echo ""
echo "===== [web] server console log ====="
cat /tmp/server-web.log
echo "===== DONE ====="
`;

// The file contains only data. It lives in an owner-only temporary directory,
// outside the checkout, and is removed even if boot/exec fails. No shell xtrace
// is enabled, so the key-bearing CLI/header commands are not logged by Bash.
const runtimeDir = await mkdtemp(join(tmpdir(), 'burrito-runtime-'));
let exitCode = 1;
try {
  await writeFile(join(runtimeDir, 'api-key'), API_KEY, { mode: 0o600 });
  console.log('[unkernel] booting Debian guest (aarch64) ...');
  const vm = await createKernel({
    kernel: KERNEL,
    distro: DISTRO,
    cpus: 2,
    memoryMiB: 1536,
    mounts: {
      '/mnt/burrito': nodeFs(BIN),
      '/mnt/burrito-runtime': nodeFs(runtimeDir),
    },
  });
  vm.onOutput((b) => process.stdout.write(b));

  console.log('[unkernel] running burritoSec demo inside the guest ...\n');
  const r = await vm.exec('/bin/bash', ['-lc', GUEST], { user: 'root', timeout: 300000 });
  console.log('\n===== guest script output =====');
  console.log(r.stdout);
  if (r.stderr) console.log('STDERR:', r.stderr);
  console.log('[unkernel] guest script exit code:', r.exitCode);
  exitCode = r.exitCode === 0 ? 0 : 1;
} finally {
  await rm(runtimeDir, { recursive: true, force: true });
}
process.exit(exitCode);
