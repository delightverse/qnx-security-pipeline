#!/usr/bin/env bash
# Audit a mkqnximage build: SBOM -> vulnerability scan (Grype) -> HTML/JSON report.
#
# Usage: scripts/audit-image.sh <mkqnximage-project-dir> [output-dir]
# Needs: QNX_SDP (or qnxsdp-env.sh sourced), grype on PATH.
# Extra report options (e.g. --fail-on kev --fail-on-secrets) go in QSP_REPORT_ARGS.
# Trusted QNX package-signing key fingerprints (SHA-256, space-separated) go in QSP_TRUSTED_KEYS.
# A release policy file (qsp-policy.toml) goes in QSP_POLICY.
# Optional:
#   QSP_ARCH=aarch64le        target architecture (default: read from the image buildfile)
#   QSP_GRYPE_VERSION=0.122.1 fail unless this Grype version is installed (reproducible scans)
#   QSP_GRYPE_DB=db.tar.zst   offline: import this vulnerability database, never update online
#   QSP_SIGNING_KEY=key.pem   sign sbom.cdx.json, report.json and qsp.sarif (FILE.sig)
set -euo pipefail

project=${1:?usage: $0 <mkqnximage-project-dir> [output-dir]}
out=${2:-out}
repo=$(cd "$(dirname "$0")/.." && pwd)
sdp=${QNX_SDP:-${QNX_TARGET:+$(dirname "$(dirname "$QNX_TARGET")")}}

if [[ -z "$sdp" || ! -d "$sdp/.packages" ]]; then
  echo "error: set QNX_SDP to the SDP root (or source qnxsdp-env.sh)" >&2
  exit 1
fi
command -v grype >/dev/null || { echo "error: grype not found on PATH" >&2; exit 1; }
if [[ -n ${QSP_GRYPE_VERSION:-} ]]; then
  have=$(grype version 2>/dev/null | awk '/^Version:/ {print $2}')
  [[ $have == "$QSP_GRYPE_VERSION" ]] || {
    echo "error: grype $have installed, policy pins $QSP_GRYPE_VERSION" >&2; exit 1; }
fi
if [[ -n ${QSP_GRYPE_DB:-} ]]; then
  # Air-gapped builds: use the given database and never reach the network.
  grype db import "$QSP_GRYPE_DB" >&2
  # No database update and no check for a newer Grype release: on a machine
  # without network either would fail or wait for a timeout.
  export GRYPE_DB_AUTO_UPDATE=false GRYPE_DB_VALIDATE_AGE=false GRYPE_CHECK_FOR_APP_UPDATE=false
fi

mkdir -p "$out"
name=$(basename "$(cd "$project" && pwd)")

trusted_args=()
for key in ${QSP_TRUSTED_KEYS:-}; do trusted_args+=(--trusted-key "$key"); done
policy_args=()
if [[ -n ${QSP_POLICY:-} ]]; then
  [[ -f $QSP_POLICY ]] || { echo "error: policy file not found: $QSP_POLICY" >&2; exit 1; }
  policy_args=(--policy "$QSP_POLICY")
fi

PYTHONPATH="$repo" python3 -m qsp sbom --sdp "$sdp" --build-dir "$project/output/build" ${QSP_ARCH:+--arch "$QSP_ARCH"} \
  --name "$name" -o "$out/sbom.cdx.json" --report "$out/files.json" --strict "${trusted_args[@]}" "${policy_args[@]}"

grype --version >&2
grype "sbom:$out/sbom.cdx.json" -o json > "$out/grype.json"

status=0
# shellcheck disable=SC2086  # QSP_REPORT_ARGS is intentionally word-split
PYTHONPATH="$repo" python3 -m qsp report --sbom "$out/sbom.cdx.json" --files "$out/files.json" \
  --grype "$out/grype.json" -o "$out/report.html" --json "$out/report.json" --sarif "$out/qsp.sarif" \
  "${policy_args[@]}" ${QSP_REPORT_ARGS:-} || status=$?

if [[ -n ${QSP_SIGNING_KEY:-} ]]; then
  PYTHONPATH="$repo" python3 -m qsp sign --key "$QSP_SIGNING_KEY" \
    "$out/sbom.cdx.json" "$out/report.json" "$out/qsp.sarif"
fi
exit "${status:-0}"
