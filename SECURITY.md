# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub: on this repository's
**Security** tab, choose **Report a vulnerability**. Do not open a public issue.

Include what you found, how to reproduce it and what an attacker could do with it.
You should get a first reply within 7 days. Fixes are released as soon as they are
ready, and reporters are credited unless they ask not to be.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Scope

In scope: the `qsp` Python package, the scripts in `scripts/`, the GitHub Action
(`action.yml`), the GitLab template and this repository's CI workflow. Examples:

- an integrity or signature check that can be bypassed (a modified file or package
  record reported as verified)
- a secret from an image appearing unredacted in a report
- a crafted image, buildfile, SBOM, Grype or VEX file that makes the tool run commands,
  write outside its output folder, or produce an HTML report that runs script
- a way for a pull request to run code on the self-hosted runner

Out of scope: vulnerabilities in QNX software, Grype, QEMU or the vulnerability data,
which should go to those projects; and findings in QNX's demo image, which the tool
reports by design.

See [docs/threat-model.md](docs/threat-model.md) for what the tool defends against
and what it does not.
