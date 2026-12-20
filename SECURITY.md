# Security policy

## Intended use

burritoSec is for authorized education and adversary simulation in disposable,
isolated lab environments. Agents execute commands and transfer files. Treat
the server, its API key and its evidence as sensitive. Do not deploy this
research source on untrusted networks, against unauthorized targets, or with
production/student secrets. No production security claim is made.

## Current limitations

- The TCP agent protocol is not an authenticated TLS transport. Optional
  pre-shared-key challenge/response and AES-GCM message encryption are not a
  complete authenticated deployment model. Perform a dedicated security review
  and add an authenticated transport (such as mTLS) before any networked
  release.
- The HTTP dashboard/API uses plain HTTP. Use loopback or an authenticated
  private lab/SSH tunnel; add a maintained TLS/reverse-proxy layer before
  wider exposure. API-key possession grants powerful agent capabilities.
- API-key authentication uses a simple SHA-256 comparison, not a password hash
  with a work factor. Generate a high-entropy random key and keep it private.
- PSKs and some command features appear in process arguments or tool output.
  Do not run system-information/environment dumps on hosts containing secrets.
  Do not share raw session logs, captures or collected files.
- Agents have no OS sandbox. Run them in disposable containers/VMs with only
  the access the exercise needs. Container isolation alone is not a security
  boundary for a hostile workload.
- The downloader uses HTTP and executes a downloaded local payload. It is a
  lab fixture, not a verified-update mechanism or a hardened auto-update agent.

## Deployment guardrails

Bind to loopback when a network is unnecessary. Use an SSH tunnel for remote
lab access. Bind the agent listener to a private lab interface and restrict
inbound connections with host/network firewall rules. Use an ephemeral random
API key (`secrets.token_hex(32)`), supply it at runtime and never commit it.
Use non-root container users, no-new-privileges, dropped capabilities and
read-only filesystems where supported. Review the lab/Windows tests carefully:
some explicitly alter Defender and firewall settings; only run those inside
an isolated, recoverable, authorized VM.

Keep captured session logs, credentials, and lab evidence out of version
control. If a secret is exposed, revoke/rotate it; deleting its latest copy does
not remove it from Git history.

## Dependency and source checks

Build and test with `--locked`, review dependency advisories, and run a secret
scan before each release. A clean secret scan is not a security audit and does
not inspect compiled binary dependencies.

## Reporting

Report security vulnerabilities privately by email at **thedunston@gmail.com**.
Do not post exploitable details or credentials in a public issue. Include the
affected version, authorized reproduction steps, impact, and a redacted
suggested fix.
