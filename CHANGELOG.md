# Changelog

All notable changes to this project. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- The [site](https://delightverse.github.io/qnx-security-pipeline/) shows qnx-sensor-gateway's
  real CI reports: its first image blocked, its hardened v1.0.0 release passing, and a
  branch with planted problems blocked, on x86_64 and aarch64, with the `qsp diff` between
  the first image and the release. QNX's demo images stay as the baseline.

## [0.2.0] - 2026-12-08

From auditing a real product with the pipeline:
[qnx-sensor-gateway](https://github.com/delightverse/qnx-sensor-gateway), a QNX resource
manager and HTTP gateway whose CI boot-tests and audits every image, and whose releases
ship signed SBOMs that are re-scanned daily.

### Added

- `qsp report` without `--files`: re-scan a released SBOM for new vulnerabilities on a
  schedule, on any runner, without the build or a QNX installation.
- `QSP_BUILD_CMD` for `boot-test.sh`: build the image with your own command instead of
  `mkqnximage --build`, so a hardened build is boot-tested exactly as it ships. Needed by
  qnx-sensor-gateway, whose build hardens the files `mkqnximage` generates.
- Programs started at boot are marked network-facing when their binary calls `listen()` or
  `accept()`, not only when their name is a known service. Found by auditing
  [qnx-sensor-gateway](https://github.com/delightverse/qnx-sensor-gateway), whose own
  `gatewayd` listens on port 8080 and was not marked.

### Changed

- The codelab follows the QNX codelab format, starts with setting up the host, and has a
  troubleshooting row for image builds that regenerate their files.

## [0.1.0] - 2026-12-05

First release. Tested with QNX SDP 8.0.5 on Ubuntu 24.04, on QEMU images for x86_64 and
aarch64le.

### Added

- **Boot test without SSH or KVM:** QNX test programs are baked into a `mkqnximage`
  image, run at the end of boot in QEMU (software emulation, no network), and report
  over the serial console. Results as JSON and JUnit XML. aarch64 preset
  (`QSP_QEMU_TARGET=aarch64`).
- **Verified SBOM:** CycloneDX 1.6 from the image buildfiles and the SDP's package
  records. Every image file is hashed and checked against the SHA-512 in its QNX
  package record, and the record's ECDSA P-521 signature is verified against a pinned
  QNX signing key.
- **Upstream versions:** QNX package numbers are not upstream versions. Versions come
  from package descriptions, upstream strings in binaries, or verified rules, and
  are never guessed. Unknown versions are reported as not scanned.
- **Vulnerability scan** with Grype, ranked with known-exploited (CISA KEV) first, and
  an upgrade plan. Offline mode with an imported database (`QSP_GRYPE_DB`).
- **Hardening checks:** debug agents started at boot, SSH configuration, empty and
  root passwords, risky permissions, unexpected setuid programs, QNX security policy,
  exploit mitigations of your own binaries (PIE, NX, RELRO, stack protector,
  FORTIFY), and programs started at boot, with network-facing ones marked.
- **Secrets in the image:** private keys, cloud and API tokens, and credentials in
  configuration files, always redacted in reports.
- **Report:** HTML dashboard (light and dark), versioned JSON with a schema, and SARIF
  2.1.0 for GitHub code scanning and IDEs.
- **Release gate:** policy file (`qsp-policy.toml`), CycloneDX VEX triage with
  required justifications, and documented exit codes.
- **Integration:** `qsp diff` between builds (Markdown for pull requests, gate on new
  risk only), detached SBOM signatures (`qsp sign` and `qsp verify`), a GitHub Action,
  a GitLab CI template and a Dependency-Track upload script.
- **Architecture** read from the boot image; a contradicting `--arch` fails the
  integrity check.
- `scripts/quickstart-check.sh`: repeats the README quick start and the codelab in a fresh
  folder from a fresh clone, and reports the first step that fails.
- [Sample reports](https://delightverse.github.io/qnx-security-pipeline/) from real x86_64 and
  aarch64 images, published with GitHub Pages from `docs/`.
- [Codelab](https://delightverse.github.io/qnx-security-pipeline/codelab/): boot-test QNX 8.0
  in CI without SSH or KVM, published as a web page generated from
  `docs/codelab-boot-test-qnx-ci.md`.

### Security

- CI runs the QNX job only on a self-hosted runner, never for pull requests. Actions
  are pinned by commit SHA, and the token is read-only.
- Secret scanning (gitleaks) and code scanning (Semgrep) on every push.

[Unreleased]: https://github.com/delightverse/qnx-security-pipeline/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/delightverse/qnx-security-pipeline/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/delightverse/qnx-security-pipeline/releases/tag/v0.1.0
