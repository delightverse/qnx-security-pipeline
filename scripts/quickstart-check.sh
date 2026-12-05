#!/usr/bin/env bash
# shellcheck disable=SC2016  # the bash -c bodies expand inside the child shell, by design
# Check the README quick start and the codelab on this machine: repeats every step in a
# fresh folder, from a fresh clone of the public repository, and stops at the first step
# that fails.
#
#   scripts/quickstart-check.sh          # x86_64 (about 10 minutes)
#   scripts/quickstart-check.sh --arm    # also the aarch64 steps (longer)
#
# Environment: QNX_SDP (default ~/qnx/qnx805), QSP_CHECK_DIR (default ~/qsp-fresh),
# QSP_REPO and QSP_REF (default: this project's GitHub repository, main).
# Nothing outside QSP_CHECK_DIR is changed.
set -uo pipefail

ROOT=${QSP_CHECK_DIR:-$HOME/qsp-fresh}
SDP=${QNX_SDP:-$HOME/qnx/qnx805}
ARM=0; [[ ${1:-} == --arm ]] && ARM=1
LOG=$ROOT/run.log
n=0

step() {  # step "name" command...
  n=$((n + 1))
  printf '\n[%02d] %s\n' "$n" "$1" | tee -a "$LOG"
  shift
  if "$@" >>"$LOG" 2>&1; then
    echo "     PASS" | tee -a "$LOG"
  else
    echo "     FAIL (exit $?). Last lines of $LOG:" | tee -a "$LOG"
    tail -25 "$LOG"
    exit 1
  fi
}

rm -rf "$ROOT" && mkdir -p "$ROOT/vms" && : > "$LOG"
cd "$ROOT" || exit 1
export PATH="$HOME/.local/bin:$PATH"

echo "Fresh run in $ROOT (log: $LOG)"
step "clone the repository" git clone -q --branch "${QSP_REF:-main}" "${QSP_REPO:-https://github.com/delightverse/qnx-security-pipeline}"
cd qnx-security-pipeline || exit 1

# README quick start: SDP environment; the tool runs in place, no install.
# shellcheck disable=SC1091
step "source the SDP environment" source "$SDP/qnxsdp-env.sh"
step "the tool runs in place, no install (python3 -m qsp)" bash -c 'python3 -m qsp --help | head -3'
step "requirements present: qcc, mkqnximage, qemu, openssl, grype" bash -c \
  'for c in qcc mkqnximage qemu-system-x86_64 openssl grype; do command -v $c || { echo "missing: $c"; exit 1; }; done; grype version | head -2'

# Codelab step 1 / README 1: a fresh image project.
step "codelab 1: create a fresh x86_64 image project" bash -c \
  'mkdir -p "$0/vms/qemu-x86" && cd "$0/vms/qemu-x86" && mkqnximage --type=qemu --arch=x86_64 --build' "$ROOT"

# Codelab step 3 / README 2.
step "codelab 3: build the test with mitigations" make -C tests/qnx
step "codelab 3: check the five mitigations from the host" bash -c \
  'python3 -c "from qsp.elfcheck import inspect; from pathlib import Path; i=inspect(Path(\"out/qnx-tests/x86_64/msgpass_test\")); print(i); assert i.pie and i.nx and i.relro==\"full\" and i.canary and i.fortify"'

# Codelab steps 4-6 / README 2.
step "codelab 4-6: boot test in QEMU (serial console)" scripts/boot-test.sh "$ROOT/vms/qemu-x86" out/qnx-tests/x86_64/msgpass_test
step "codelab 6: JSON and JUnit results written" bash -c \
  'cat out/boot-test.json && grep -q "failures=\"0\"" out/boot-test.xml'
step "codelab troubleshooting: --clean removes the hooks" bash -c \
  'scripts/boot-test.sh --clean "$0/vms/qemu-x86" && ! grep -q "qsp boot-test" "$0/vms/qemu-x86/local/snippets/post_start.custom"' "$ROOT"

# README 3: audit with the release policy flags, as written (the demo image fails the gate: exit 3).
step "README 3: audit the image (gate expected to block, exit 3)" bash -c \
  'QSP_REPORT_ARGS="--fail-on kev --fail-on-secrets --fail-on-hardening high" scripts/audit-image.sh "$0/vms/qemu-x86" out; s=$?; echo "audit exit $s"; [ $s -eq 3 ]' "$ROOT"
step "README: outputs listed in the README exist" bash -c \
  'for f in sbom.cdx.json files.json grype.json report.html report.json qsp.sarif boot-console.log boot-test.json boot-test.xml; do test -s out/$f || { echo "missing out/$f"; exit 1; }; done; ls -la out'

if (( ARM )); then
  step "codelab 8: requirements for aarch64" bash -c 'command -v qemu-system-aarch64'
  step "codelab 8: create a fresh aarch64 image project" bash -c \
    'mkdir -p "$0/vms/qemu-aarch64" && cd "$0/vms/qemu-aarch64" && mkqnximage --type=qemu --arch=aarch64le --build' "$ROOT"
  step "codelab 8: build the test for aarch64" make -C tests/qnx ARCH=aarch64le
  step "codelab 8: boot test on aarch64" env QSP_QEMU_TARGET=aarch64 QSP_BOOT_TIMEOUT=900 QSP_OUT=out-arm \
    scripts/boot-test.sh "$ROOT/vms/qemu-aarch64" out/qnx-tests/aarch64le/msgpass_test
fi

echo
echo "All $n steps passed. Full log: $LOG"
