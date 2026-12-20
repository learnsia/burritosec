# Changelog

## [Unreleased]

### Added

- Added the project-wide [MIT License](LICENSE).
- Static HTML documentation and one-page site under `docs/` (`index.html`, `features.html`,
  `demo.html`, `readme.html`, `security.html`, `versioning.html`, `changelog.html`,
  `docker-demo.html`, and `unkernel.html`) with curated live web and CLI screenshots under
  `docs/assets/screenshots/` captured against Windows 11 (`ws-01-win11`), Debian 12, and
  Fedora 42.
- Source-export allowlist support for `docs/` and PNG-magic-validated curated screenshots
  under `docs/assets/screenshots/`, plus a `make github-export` target in `Makefile` that
  exports the clean source tree into a separate directory ready for GitHub import.

### Changed

- Restricted GitHub source exports (and `.gitattributes` `export-ignore`) so AI/agent files,
  project tests, CI/release workflows, and internal-only scripts/docs are excluded; only
  client/server code, web code, Makefiles, demo build support, and essential repo metadata
  are exported.

### Fixed

- Resolved undeclared `apiKey` reference in dashboard `refreshCollected()` (`multi_APIrvserver/static/index.html`).
- Aligned stale crate labels in the `/build` feature list (`multi_APIrvserver/static/build.js`) with `Cargo.toml` (`tokio` for `netscan`, `frnsc-hive` for `reg_analyze`).

## [0.5.0] - 2026-12-18

### Added

- GitHub source-export tooling: a clean ZIP with source revision metadata and
  a SHA-256 checksum, without local evidence or the private Git history.
- Automated source/package validation, advisory and secret scanning, and a
  manually triggered draft-release workflow.
- A project-wide versioning workflow, checked Cargo versions and CLI `--version`
  output. `0.5.0` is the first unified development baseline (the highest
  existing crate version), not an already published release.

### Changed

- Updated dependency locks, maintained ZIP support and bounded native TCP
  scanning (32 concurrent probes, at most 1024 ports per command).
- Bound the HTTP listener to the operator-selected address; demo agents and
  distro test runtimes now use an unprivileged user and dropped capabilities.
- Excluded test evidence, compiled test binaries, caches and machine-local
  tooling from source control, while preserving local test logs.
- Replaced sample API-key defaults with required configuration and replaced
  the Windows harness's hardcoded password with an environment variable.
- Documented the lab-only scope and transport/security limitations.

### Removed

- Retired the `toRemove/` source copies (already deleted in the working tree)
  from the maintained source tree; Git history retains them.
- The compiled Windows marker executable remains reproducible from `marker.c`.

### Known limitations

- Agent transport is not suitable for untrusted networks or sensitive data.
