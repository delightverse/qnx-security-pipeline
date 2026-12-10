# qnx-security-pipeline

Build, boot-test and audit QNX 8.0 images in CI: a **signed, verified SBOM** of
everything in the image, the **known vulnerabilities** in it, the **secrets** that
should not be in it, and **tests that run on QNX itself**, ending in one release
gate.

**[See it on a real product](https://delightverse.github.io/qnx-security-pipeline/)**:
[qnx-sensor-gateway](https://github.com/delightverse/qnx-sensor-gateway)'s first image
blocked, its hardened release passing, and planted problems caught, on x86_64 and aarch64,
with the reports from its CI.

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
| Attack surface | `qsp sbom` | Every program the startup scripts launch, network-facing ones marked: known services by name, and any other program (such as your own daemon) whose binary calls `listen()` or `accept()` |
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
| Target | QNX 8.0 in QEMU: x86_64 and aarch64le (`mkqnximage --type=qemu --arch=...`) |
| Toolchain | `qcc` (GCC 12.2.0; `gcc_ntox86_64`, `gcc_ntoaarch64le`) |
| Python | 3.11 or newer, standard library only |
| Other | `openssl` (signature checks; the SDP's own is used once `qnxsdp-env.sh` is sourced), QEMU 8.2 (`qemu-system-x86_64`, or `qemu-system-aarch64` from Ubuntu's `qemu-system-arm`) for the boot test, [Grype](https://github.com/anchore/grype) (vulnerability scan) |

QNX software is licensed separately and is **not** included in this repository.

aarch64 images also need two SDP packages that a default install may lack:
`com.qnx.qnx800.target.qemuvirt` (provides `startup-qemu-virt`) and
`com.qnx.qnx800.target.driver.virtio.devb` (the disk driver `devb-virtio`). Without the
second, mkqnximage builds an image that cannot mount its disk; the audit reports the
driver as missing on the build host.

## Quick start

Once, install the host tools (Ubuntu 24.04) and get the code:

```sh
sudo apt install qemu-system-x86 git make
curl -sSfL https://get.anchore.io/grype | sudo sh -s -- -b /usr/local/bin   # Grype
git clone https://github.com/delightverse/qnx-security-pipeline
cd qnx-security-pipeline
```

No install step for the tool itself: it uses only the Python standard library and the
scripts run it from the repository (`python3 -m qsp --help`). To also have a `qsp`
command, `sudo apt install pipx && pipx install .`.

Then, with the QNX SDP set up:

```sh
source ~/qnx/qnx805/qnxsdp-env.sh          # your SDP path

# 1. A QNX image to audit (skip if you have one)
mkdir -p ~/qnx/vms/qemu-x86 && (cd ~/qnx/vms/qemu-x86 && mkqnximage --type=qemu --arch=x86_64 --build)

# 2. Build the on-target tests and run them on QNX
make -C tests/qnx
scripts/boot-test.sh ~/qnx/vms/qemu-x86 out/qnx-tests/x86_64/msgpass_test

# 3. Audit the image and apply a release policy
QSP_REPORT_ARGS="--fail-on kev --fail-on-secrets --fail-on-hardening high" \
  scripts/audit-image.sh ~/qnx/vms/qemu-x86 out
xdg-open out/report.html
```

On QNX's demo image, step 3 ends with `POLICY FAIL` and exit status 3: the image ships
SSH host keys and starts a debug agent at boot, which the gate is there to stop.
`mkqnximage` may print a note about `--ssh-ident`; it is informational.

To check the whole quick start and codelab on your machine, run
[`scripts/quickstart-check.sh`](scripts/quickstart-check.sh): it repeats every step in
a fresh folder from a fresh clone and reports the first one that fails.

Outputs in `out/`: `sbom.cdx.json`, `files.json` (per-file integrity), `grype.json`,
`report.html`, `report.json`, `qsp.sarif`, and from the boot test `boot-console.log`,
`boot-test.json`, `boot-test.xml`. The target architecture is read from the image
buildfile, so the same commands work for an aarch64 project. To remove the boot-test
hooks from an image project: `scripts/boot-test.sh --clean <project>`.

### Exit codes

| Command | 0 | 1 | 2 | 3 |
|---|---|---|---|---|
| `qsp sbom --strict` | verified | usage error | integrity, signature or architecture failure | |
| `qsp report` | policy passed | usage error | | policy failed |
| `qsp diff` | no new risk | usage error | | new risk at `--fail-on-new` level |
| `qsp verify` | signatures valid | usage error | a signature does not match | |
| `boot-test.sh` | tests passed | a test failed | setup or boot problem | |
| `audit-image.sh` | as `qsp report` | setup error | integrity failure (SBOM stage) | policy failed |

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
- uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
  if: always()
  with: { name: qnx-audit, path: out/ }
```

Or use the composite action from this repository (pin a commit SHA):

```yaml
- uses: delightverse/qnx-security-pipeline@<commit-sha>
  with:
    sdp: ${{ vars.QNX_SDP }}
    image-project: ${{ vars.QNX_IMAGE_PROJECT }}
    policy: qsp-policy.toml
    vex: qsp-vex.json
```

GitLab: include [`ci-templates/gitlab-qnx-audit.yml`](ci-templates/gitlab-qnx-audit.yml);
boot tests appear in the merge-request test widget and the SBOM as a CycloneDX report.

Nothing is uploaded anywhere unless you choose to: the tool runs entirely on your
build machine.

**Self-hosted runner safety.** Never run the QNX job on `pull_request` from forks:
it executes code from the pull request on your machine. This repository's workflow
runs it only on pushes and manual dispatch.

### Options for the audit script

| Variable | Effect |
|---|---|
| `QSP_POLICY` | Release policy file |
| `QSP_REPORT_ARGS` | Extra `qsp report` arguments, e.g. `--vex qsp-vex.json --fail-on kev` |
| `QSP_TRUSTED_KEYS` | Extra trusted QNX package-signing public keys |
| `QSP_ARCH` | Target architecture; by default read from the image buildfile (`[virtual=...]`) |
| `QSP_GRYPE_VERSION` | Fail unless this Grype version is installed (reproducible results) |
| `QSP_GRYPE_DB` | Air-gapped: import this Grype database archive; no database update or Grype version check online (verified with the network blocked: same findings as online) |
| `QSP_SIGNING_KEY` | Sign `sbom.cdx.json`, `report.json` and `qsp.sarif` (`FILE.sig`) |

**Offline build machines.** On a connected machine, download the database archive that
`grype db status` (or `grype db list`) names and check its SHA-256 (the `checksum` in
the URL). Copy it across, then run the audit with `QSP_GRYPE_DB=/path/to/db.tar.zst`.

If your image build does more than `mkqnximage --build` (for example, hardening the files
`mkqnximage` generates), give the boot test that command with `QSP_BUILD_CMD`, so the image
it boots is built exactly like the one you ship.

For an aarch64 image (`mkqnximage --type=qemu --arch=aarch64le`), boot-test with
`QSP_QEMU_TARGET=aarch64`: QEMU's ARM "virt" machine with the virtio devices the image
expects. Other targets take `QSP_QEMU`, `QSP_QEMU_MACHINE`, `QSP_QEMU_DISK_DEVICE` and
related settings (see the header of [`scripts/boot-test.sh`](scripts/boot-test.sh)).

### Compare two builds

```bash
python3 -m qsp diff old/sbom.cdx.json new/sbom.cdx.json \
  --old-report old/report.json --new-report new/report.json \
  --markdown diff.md --fail-on-new high
```

Lists components added, removed and changed, and vulnerabilities introduced and
fixed. `diff.md` is ready to post on a pull request; `--fail-on-new` gates only on
risk the change introduced.

### Keep watching released images

A vulnerability published after a release is not seen until someone scans again. Every
release keeps its SBOM, so re-scan it on a schedule; no QNX installation is needed, so a
GitHub-hosted runner can do it:

```bash
grype sbom:sbom.cdx.json -o json > grype.json
python3 -m qsp report --sbom sbom.cdx.json --grype grype.json --policy qsp-policy.toml \
  -o rescan.html --json rescan.json
```

Without `--files`, the report covers vulnerabilities only: integrity, hardening and secrets
were checked when the image was built. With the release policy, a newly known-exploited
vulnerability fails the run, and GitHub notifies the maintainers.
[qnx-sensor-gateway's `rescan.yml`](https://github.com/delightverse/qnx-sensor-gateway/blob/main/.github/workflows/rescan.yml)
does this daily for its latest release, after checking the SBOM's signature.

### Sign the SBOM

```bash
python3 -m qsp sign --key release-key.pem out/sbom.cdx.json      # writes .sig
python3 -m qsp verify --key release-pub.pem out/sbom.cdx.json
```

Detached signatures with `openssl` (SHA-256), so customers can verify the SBOM
with `openssl dgst -sha256 -verify release-pub.pem -signature sbom.cdx.json.sig sbom.cdx.json`.

## Integrations

| Output | File | Use |
|---|---|---|
| SBOM | `sbom.cdx.json` | CycloneDX 1.6: import into an SBOM platform (OWASP Dependency-Track and others) or give to customers |
| Findings | `qsp.sarif` | SARIF 2.1.0: GitHub code scanning, Azure DevOps and IDE SARIF viewers; stable fingerprints track findings across builds |
| Report data | `report.json` | Versioned and described by [`schemas/report.schema.json`](schemas/report.schema.json) |
| Signatures | `*.sig` | Detached signatures over the SBOM and reports (`QSP_SIGNING_KEY`) |
| Boot tests | `boot-test.xml` | JUnit XML: test results in GitHub, GitLab (`artifacts:reports:junit`), Jenkins and Azure |
| Policy | `qsp-policy.toml` | Release rules versioned in your repository ([example](examples/qsp-policy.toml)); pass with `QSP_POLICY` or `--policy` |

To show findings in GitHub code scanning, upload the SARIF file with GitHub's
`upload-sarif` action in a job with `security-events: write` permission.

To keep watching a released image for new advisories, upload its SBOM to OWASP
Dependency-Track (API key with `BOM_UPLOAD` in the environment, never on the command line):

```bash
DT_URL=https://dtrack.example.com DT_API_KEY=... \
  scripts/upload-dependency-track.sh out/sbom.cdx.json my-qnx-image 1.2.0
```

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
`3c39cc91e5da80bef7b54543b6012da554e0b8a393a1b27b9d47d6a8bb976952`, which signed every
record checked in SDP 8.0.5 (87 at install, and the two aarch64 packages added later). This is trust on first use: we have not found a
fingerprint published by QNX. Use `--trusted-key` to add keys and `--trust-any-key`
to report without pinning.

**Architecture.** Buildfiles name most SDP files without a path (`sbin/devb-virtio`),
so the tool looks them up under the target architecture, and the wrong one would verify
the wrong files. The architecture comes from the boot image's `[virtual=ARCH,...]`
attribute; an explicit `--arch` that contradicts it, or the ELF headers of your own
programs, fails the integrity check.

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
- Tested on QEMU images for x86_64 and aarch64le (SDP 8.0.5): audit and boot test on both.
  Real boards use the same package metadata; their boot tests need the board, not QEMU.
- The boot test boots without networking, so tests needing a network are out of scope.

## Learn more

- [Reports from a real product](https://delightverse.github.io/qnx-security-pipeline/): qnx-sensor-gateway from blocked to released, a branch with planted problems, and QNX's own demo images as a baseline: HTML report, SBOM, SARIF, boot console
- [Codelab: boot-test QNX 8.0 in CI without SSH or KVM](https://delightverse.github.io/qnx-security-pipeline/codelab/) ([Markdown source](docs/codelab-boot-test-qnx-ci.md))
- [Threat model](docs/threat-model.md): what the tool protects against, and what it does not
- [Security policy](SECURITY.md) and [changelog](CHANGELOG.md)

## Development

```sh
sudo apt install python3-venv               # once, on Ubuntu
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python3 -m ruff check qsp tests && python3 -m mypy qsp && python3 -m unittest
```

Unit tests use a synthetic SDP and need no QNX installation.

The codelab page (`docs/codelab/index.html`) is generated from its Markdown with
`python3 scripts/build-codelab.py`; CI fails if the two are out of step.

## License

Apache-2.0. See [LICENSE](LICENSE).
