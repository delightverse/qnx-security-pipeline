# Threat model

What qnx-security-pipeline defends against, what it relies on, and what it does not
cover. It is written for the teams who use the tool and for anyone reviewing its
results.

## What the tool protects

| Asset | Why it matters |
|---|---|
| The QNX image that ships | It runs in a car, robot or controller; what is in it is what attackers face |
| The SBOM | Customers and regulators rely on it as the list of what ships |
| The release decision | A gate that passes when it should not lets a known risk ship |
| Secrets inside the image | Keys and tokens baked into firmware are copied with every device |
| The build machine and its QNX licence | The self-hosted runner holds both |

## Trust boundaries

```
 QNX (package signing key) ──signs──▶ SDP package records ──┐
                                                            ▼
 your repository ──▶ buildfiles, own code ──▶ [ build host: qsp, Grype, openssl, QEMU ] ──▶ reports, SBOM, gate
                                                            ▲                 │
 Anchore (vulnerability database) ──────────────────────────┘                 ▼
                                                              QNX guest in QEMU (no network)
```

- **Trusted:** the build host and its user account, `openssl`, Python, and the QNX
  signing key pinned in the tool.
- **Checked, not trusted:** every image file and every SDP package record. Files are
  hashed against their records, and records are verified against the pinned key.
- **Untrusted input:** buildfiles, file contents, Grype output, VEX and policy files
  are parsed as data. Nothing from them is executed, and the HTML report escapes all
  of it.
- **Isolated:** test programs run inside the QEMU guest, with no network and a disk
  in `snapshot=on` mode.

## Threats and how the tool answers them

| # | Threat | Answer | Where |
|---|---|---|---|
| T1 | A file in the image was modified after QNX shipped it (tampered SDP, compromised mirror, local edit) | SHA-512 of every image file compared with its package record; a mismatch fails `--strict` | `sbom.py`, `packages.py` |
| T2 | A package record was forged to match a modified file | Record signature (ECDSA P-521, SHA-512) verified with `openssl`, and the signer key must match a pinned fingerprint | `signatures.py` |
| T3 | Records signed by an unexpected key | More than one signer key, or an unpinned key, fails `--strict` | `__main__.py` |
| T4 | The audit looks at the wrong files (wrong target architecture) | Architecture read from the boot image's `[virtual=...]`; a contradicting `--arch` fails `--strict` | `buildfile.py` |
| T5 | A component's version is misread, hiding or inventing vulnerabilities | QNX package numbers are never used as upstream versions without a verified rule; unknown versions are listed as not scanned | `versions.py` |
| T6 | A known-exploited vulnerability ships | KEV findings ranked first; `fail_on = "kev"` or higher blocks the release | `report.py`, `policy.py` |
| T7 | A finding is silently dismissed | Suppression only through VEX with a justification or detail; triaged findings stay visible in the report | `vex.py` |
| T8 | A debug agent, weak SSH setting, empty password or unexpected setuid program ships | Hardening checks on the image's own configuration | `hardening.py` |
| T9 | Your binaries lack exploit mitigations | PIE, NX, RELRO, stack protector and FORTIFY read from the ELF files | `elfcheck.py` |
| T10 | A private key or token is baked into the image | Secret scan of non-package files; values redacted in every output | `secrets.py` |
| T11 | The report itself leaks or attacks its reader | Secrets redacted; all data HTML-escaped; only http(s) links emitted | `report_html.py` |
| T12 | The SBOM is altered after the build | Optional detached signature (`qsp sign`), verifiable with plain `openssl` | `signing.py` |
| T13 | A pull request runs code on the self-hosted runner | The QNX job never runs for pull requests; dedicated runner account with read-only SDP access; actions pinned by SHA; approval required for outside contributors | `.github/workflows/ci.yml` |
| T14 | An offline vulnerability database was swapped | Grype verifies a `checksum` in a URL; for a file, check its SHA-256 before import (documented) | README |

## What the tool relies on

- **The pinned QNX key is trust on first use.** We found no fingerprint published by
  QNX. The key is the one that signed every record in SDP 8.0.5 as installed. If it
  was wrong from the start, T2 does not hold. Teams can pin their own keys with
  `--trusted-key`.
- **The build host is honest.** An attacker who controls the build machine can change
  the tool, the SDP or the results. Protect the runner like a signing machine.
- **The vulnerability data is complete.** Matching is only as good as Anchore's
  database and the CPEs used.

## What it does not cover

- **Version matches are leads, not proof.** QNX may backport a fix without changing a
  version, and some advisories depend on configuration. Confirm each finding against
  the image and QNX's advisories, and record the decision in VEX.
- **QNX's own components** are listed in the SBOM but are not in public vulnerability
  databases.
- **Generated files** (written during the image build, such as `passwd`) have no
  package record, so they are classified, not verified.
- **Heuristic checks:** the list of programs started at boot comes from reading
  startup scripts (network-facing ones are recognised by name or by calling `listen()`
  or `accept()`; a program that only connects out is not marked), and the secret scan uses known formats. Both are starting points
  for review.
- **Runtime behaviour:** the boot test runs your tests, and the tool does no fuzzing or
  dynamic analysis of the image.
- **Real hardware:** tested on QEMU images. Board images use the same package
  metadata, but their boot tests need the board.
