#!/usr/bin/env bash
# Upload the image SBOM to OWASP Dependency-Track for continuous monitoring:
# Dependency-Track re-checks it against new advisories after the build is done.
#
#   DT_URL=https://dtrack.example.com DT_API_KEY=... \
#     scripts/upload-dependency-track.sh out/sbom.cdx.json my-qnx-image 1.2.0
#
# The API key needs the BOM_UPLOAD permission (and PROJECT_CREATION_UPLOAD to create
# the project on first upload). Pass it through the environment, never as an argument.
set -euo pipefail

[[ $# -eq 3 ]] || { echo "usage: $0 SBOM PROJECT_NAME PROJECT_VERSION" >&2; exit 1; }
sbom=$1 name=$2 version=$3
: "${DT_URL:?set DT_URL to the Dependency-Track API server URL}"
: "${DT_API_KEY:?set DT_API_KEY}"
[[ -f $sbom ]] || { echo "error: SBOM not found: $sbom" >&2; exit 1; }
command -v curl >/dev/null || { echo "error: curl not found" >&2; exit 1; }

# The key goes in a header file read by curl, so it never appears in the process list.
hdr=$(mktemp)
trap 'rm -f "$hdr"' EXIT
chmod 600 "$hdr"
printf 'X-Api-Key: %s\n' "$DT_API_KEY" > "$hdr"

curl --fail-with-body --silent --show-error -X POST "${DT_URL%/}/api/v1/bom" \
  -H "@$hdr" \
  --form-string autoCreate=true \
  --form-string "projectName=$name" \
  --form-string "projectVersion=$version" \
  -F "bom=@$sbom"
echo
echo "Uploaded $sbom to Dependency-Track as $name $version" >&2
