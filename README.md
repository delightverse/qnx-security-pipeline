# qnx-security-pipeline

Build, boot-test and audit QNX 8.0 images in CI: a **signed, verified SBOM** of
everything in the image, the **known vulnerabilities** in it, the **secrets** that
should not be in it, and **tests that run on QNX itself**, ending in one release
gate.

## Why

QNX runs in cars, medical devices and industrial controllers, where regulators and
customers now expect a software bill of materials (SBOM) and evidence that known
vulnerabilities are managed. General-purpose SBOM scanners find components by
reading a Linux package database (dpkg, rpm, apk) inside an image. A QNX image has
none, so they see little or nothing.

This tool reads what a QNX build actually knows: the image's own buildfiles and the
QNX SDP's signed package records. Every file in the image is traced to the exact
QNX package that installed it, checked byte for byte, and covered by QNX's
signature.

## What it does

| Stage | Command | Result |
|---|---|---|
| Inventory and integrity | `qsp sbom` | CycloneDX 1.6 SBOM; every package file's SHA-512 checked against its QNX package record; every record's ECDSA P-521 signature verified against QNX's pinned key |
| Vulnerabilities | `grype` on the SBOM | Matches for open-source components (OpenSSL, OpenSSH, libxml2, …) |
| Binary hardening | `qsp sbom` | PIE, non-executable stack, full RELRO, stack protector and fortify for every ELF; your own binaries' gaps become findings, QNX's are summarised |
| Hardening | `qsp sbom` | Debug agents started at boot (`qconn`, `pdebug`, `telnetd`), SSH root login and password paths (including PAM keyboard-interactive), accounts without passwords, setuid and world-writable files, no QNX security policy (secpol) |
| Attack surface | `qsp sbom` | Every program the startup scripts launch, network-facing ones marked |
| Secrets | `qsp sbom` | Private keys, cloud and API tokens, passwords in configuration files; values are always redacted |
| Report and gate | `qsp report` | HTML dashboard and JSON; fails the build on known-exploited vulnerabilities, chosen severities, private keys, hardening findings, or integrity problems |
| On-target tests | `scripts/boot-test.sh` | Builds the image with your tests baked in, boots it headless in QEMU, reads pass/fail from the console |

`scripts/audit-image.sh` runs the first three stages in one command.

### On a real image

Audit of the default `mkqnximage` x86_64 QEMU image from QNX SDP 8.0.5:

- 175 package files verified against QNX's records; 87 package records with valid
  signatures, all from one key
- 11 open-source components identified with upstream versions; 74 vulnerability
  matches, 1 of them on CISA's Known Exploited Vulnerabilities list
- 2 SSH host **private keys** baked into the image (every device built from it
  would share them)
- the QNX IDE agent `qconn` started at boot, SSH root login allowed, and SSH still
  accepting passwords through PAM although `PasswordAuthentication no` is set
- `tests/qnx/msgpass_test`, a QNX message-passing self-test (ChannelCreate,
  MsgSend/MsgReceive/MsgReply), passing on QNX 8.0 in QEMU

## Requirements

| | Tested with |
|---|---|
| Host | Linux x86_64 (Ubuntu 24.04) |
| QNX | QNX SDP 8.0.5 (`qnxsdp-env.sh` sourced), `mkqnximage` |
| Target | x86_64, QNX 8.0 in QEMU (`mkqnximage --type=qemu --arch=x86_64`) |
| Toolchain | `qcc` (GCC 12.2.0, `gcc_ntox86_64`) |
| Python | 3.11 or newer, standard library only |
| Other | `openssl` (signature checks), `qemu-system-x86_64` 8.2 (boot test), [Grype](https://github.com/anchore/grype) (vulnerability scan) |

QNX software is licensed separately and is **not** included in this repository.

## Quick start

```sh
source ~/qnx/qnx805/qnxsdp-env.sh          # your SDP path
pip install .                              # or run in place with PYTHONPATH=.

# 1. A QNX image to audit (skip if you have one)
mkdir -p ~/qnx/vms/qemu-x86 && cd ~/qnx/vms/qemu-x86
mkqnximage --type=qemu --arch=x86_64 --build
cd -

# 2. Build the on-target tests and run them on QNX
make -C tests/qnx
scripts/boot-test.sh ~/qnx/vms/qemu-x86 out/qnx-tests/x86_64/msgpass_test

# 3. Audit the image and apply a release policy
QSP_REPORT_ARGS="--fail-on kev --fail-on-secrets --fail-on-hardening high" \
  scripts/audit-image.sh ~/qnx/vms/qemu-x86 out
xdg-open out/report.html
```

Outputs in `out/`: `sbom.cdx.json`, `files.json` (per-file integrity),
`grype.json`, `report.html`, `report.json`, `boot-console.log`, `boot-test.json`.

### Exit codes

| Command | 0 | 1 | 2 | 3 |
|---|---|---|---|---|
| `qsp sbom --strict` | verified | usage error | integrity or signature failure | |
| `qsp report` | policy passed | usage error | | policy failed |
| `boot-test.sh` | tests passed | a test failed | setup or boot problem | |

## Use in CI

Run on a machine with the QNX SDP installed (the SDP licence is per user, so a
self-hosted runner is typical). After your image build:

```yaml
- name: Test on QNX
  run: |
    source "$QNX_SDP/qnxsdp-env.sh"
    make -C tests/qnx
    scripts/boot-test.sh "$IMAGE_PROJECT" out/qnx-tests/x86_64/*
- name: Audit image
  run: |
    source "$QNX_SDP/qnxsdp-env.sh"
    QSP_REPORT_ARGS="--fail-on kev --fail-on-secrets" scripts/audit-image.sh "$IMAGE_PROJECT" out
- uses: actions/upload-artifact@v4
  if: always()
  with: { name: qnx-audit, path: out/ }
```

The SBOM is standard CycloneDX, so it can be imported into SBOM platforms such as
OWASP Dependency-Track or handed to customers. Nothing is uploaded anywhere: the
tool runs entirely on your build machine.

## Integrations

| Output | File | Use |
|---|---|---|
| SBOM | `sbom.cdx.json` | CycloneDX 1.6: import into an SBOM platform (OWASP Dependency-Track and others) or give to customers |
| Findings | `qsp.sarif` | SARIF 2.1.0: GitHub code scanning, Azure DevOps and IDE SARIF viewers; stable fingerprints track findings across builds |
| Report data | `report.json` | Versioned and described by [`schemas/report.schema.json`](schemas/report.schema.json) |
| Boot tests | `boot-test.xml` | JUnit XML: test results in GitHub, GitLab (`artifacts:reports:junit`), Jenkins and Azure |
| Policy | `qsp-policy.toml` | Release rules versioned in your repository ([example](examples/qsp-policy.toml)); pass with `QSP_POLICY` or `--policy` |

To show findings in GitHub code scanning, upload the SARIF file with GitHub's
`upload-sarif` action in a job with `security-events: write` permission.

## Triage with VEX

A finding that does not apply to your product (wrong configuration, code not
reachable) is recorded in a [CycloneDX VEX](https://cyclonedx.org/capabilities/vex/)
file in your repository, with the reason. `not_affected`, `false_positive` and
`resolved` findings leave the counts and the release gate but stay listed in the
report as triaged; a suppression without a justification or detail is rejected.
See [`examples/qsp-vex.json`](examples/qsp-vex.json). Pass it with `--vex` or list it
under `[vex] files` in the policy file.

## How it decides

**Integrity.** Each SDP package has a record (`AssetDescriptor.json`) listing the
SHA-512 of every file it installed, signed by QNX (`package.sig`, ECDSA P-521 with
SHA-512). The tool verifies the signature with `openssl`, then hashes each image
file and compares it with the record. Symlinks are followed to the real file.

**Trust in the signing key.** The key inside `package.sig` proves nothing alone, so
the tool pins the key fingerprint
`3c39cc91e5da80bef7b54543b6012da554e0b8a393a1b27b9d47d6a8bb976952`, which signed all
87 records checked in SDP 8.0.5. This is trust on first use: we have not found a
fingerprint published by QNX. Use `--trusted-key` to add keys and `--trust-any-key`
to report without pinning.

**Upstream versions.** QNX numbers its packages its own way (Unbound is package
`0.6.0`), and binaries carry a QNX stamp `name/package-version`, which is not the
upstream version. Versions come from, in order: the package description, a real
upstream version string in a binary (`OpenSSH_10.4p1`), or QNX's package number
only for projects where it was checked to match upstream. Anything else is reported
as **not scanned**, never guessed.

**Findings are version matches.** QNX may backport fixes without changing version
numbers, and some advisories depend on configuration. Treat each finding as a lead
to confirm against the image and QNX's advisories.

## Limitations

- Vulnerability matching covers open-source components only; QNX's own components
  are listed in the SBOM but not in public vulnerability databases.
- Tested on x86_64 QEMU images; aarch64 builds use the same metadata but are untested.
- The boot test boots without networking, so tests needing a network are out of scope.

## Development

```sh
python3 -m pip install -r requirements-dev.txt
python3 -m ruff check qsp tests && python3 -m mypy qsp && python3 -m unittest
```

Unit tests use a synthetic SDP and need no QNX installation.

## License

Apache-2.0. See [LICENSE](LICENSE).
