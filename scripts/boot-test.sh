#!/usr/bin/env bash
# Boot a mkqnximage project in QEMU with QNX test programs baked in, and report
# whether they passed. No SSH: tests run at the end of boot and print markers to
# the serial console, which this script reads.
#
# Usage:
#   scripts/boot-test.sh <mkqnximage-project-dir> <qnx-test-binary>...
#   scripts/boot-test.sh --clean <mkqnximage-project-dir>   # remove the test hooks
#
# Environment (all optional):
#   QSP_OUT            output folder (default: ./out)
#   QSP_BOOT_TIMEOUT   seconds to wait for the tests to finish (default: 300)
#   QSP_QEMU_CPU       QEMU CPU model (default: Haswell; emulated, works without KVM)
#   QSP_QEMU_ACCEL     QEMU accelerator (default: tcg)
#   QSP_QEMU           QEMU binary (default: qemu-system-x86_64)
#   QSP_QEMU_MACHINE   machine arguments (default: "-machine pc,accel=$QSP_QEMU_ACCEL -cpu $QSP_QEMU_CPU")
#   QSP_QEMU_DISK_IF   disk interface (default: ide)
#   QSP_QEMU_TARGET    aarch64: QEMU "virt" settings matching mkqnximage --arch=aarch64le
#                      (ARMv8 machine and CPU, virtio-mmio disk and random devices)
#   QSP_QEMU_DISK_DEVICE  attach the disk as this device (e.g. virtio-blk-device)
#   QSP_QEMU_RNG_DEVICE   random-number device (default: virtio-rng-pci)
#   QSP_QEMU_EXTRA     extra QEMU arguments, placed between the disk and random devices
#   QSP_BUILD_CMD      command that builds the image, run in the project directory
#                      (default: mkqnximage --build). Use it when your build changes
#                      mkqnximage's generated files, e.g. to harden them, so the image
#                      that is booted is built exactly like the one you ship.
#
# Outputs in $QSP_OUT: boot-console.log, boot-test.json, boot-test.xml (JUnit).
# Exit status: 0 all tests passed, 1 a test failed, 2 setup/boot problem.
set -euo pipefail

BEGIN='# >>> qsp boot-test: managed by qnx-security-pipeline, do not edit'
END='# <<< qsp boot-test'

die() { echo "error: $*" >&2; exit 2; }

strip_block() {
  local file=$1
  [[ -f $file ]] || : > "$file"
  # Delete any previous managed block (inclusive).
  sed -i "\|^${BEGIN}\$|,\|^${END}\$|d" "$file"
}

if [[ ${1:-} == --clean ]]; then
  project=$(cd "${2:?usage: $0 --clean <project-dir>}" && pwd)
  strip_block "$project/local/snippets/system_files.custom"
  strip_block "$project/local/snippets/post_start.custom"
  echo "Removed boot-test hooks from $project (rebuild the image to drop the tests)."
  exit 0
fi

[[ $# -ge 2 ]] || die "usage: $0 <project-dir> <qnx-test-binary>..."
project=$(cd "$1" && pwd) || die "project folder not found: $1"
shift

command -v mkqnximage >/dev/null || die "mkqnximage not found: source qnxsdp-env.sh (qnxenv) first"
if [[ ${QSP_QEMU_TARGET:-} == aarch64 ]]; then
  # From mkqnximage's qemu/runimage (ARMv8 preset). Its drivers expect virtio-mmio
  # devices at fixed slots: disk 0xa003e00, network 0xa003c00, random 0xa003a00.
  # QEMU fills slots in command-line order, so a NIC with no backend keeps the
  # network slot taken and the guest stays offline.
  : "${QSP_QEMU:=qemu-system-aarch64}" "${QSP_QEMU_MACHINE:=-machine virt-4.2 -cpu cortex-a57}"
  : "${QSP_QEMU_DISK_DEVICE:=virtio-blk-device}" "${QSP_QEMU_RNG_DEVICE:=virtio-rng-device}"
  : "${QSP_QEMU_EXTRA:=-device virtio-net-device}"
elif [[ -n ${QSP_QEMU_TARGET:-} ]]; then
  die "unknown QSP_QEMU_TARGET: $QSP_QEMU_TARGET (supported: aarch64)"
fi
qemu=${QSP_QEMU:-qemu-system-x86_64}
command -v "$qemu" >/dev/null || die "$qemu not found"
[[ -d $project/local/snippets ]] || die "$project is not a mkqnximage project (no local/snippets)"

out=${QSP_OUT:-$PWD/out}
timeout_s=${QSP_BOOT_TIMEOUT:-300}
cpu=${QSP_QEMU_CPU:-Haswell}
accel=${QSP_QEMU_ACCEL:-tcg}
read -r -a machine <<< "${QSP_QEMU_MACHINE:--machine pc,accel=$accel -cpu $cpu}"
disk_if=${QSP_QEMU_DISK_IF:-ide}
read -r -a extra <<< "${QSP_QEMU_EXTRA:-}"
mkdir -p "$out"
out=$(cd "$out" && pwd)

# 1. Hook the tests into the image through mkqnximage's own snippet files.
snip="$project/local/snippets"
strip_block "$snip/system_files.custom"
strip_block "$snip/post_start.custom"
{
  echo "$BEGIN"
  for bin in "$@"; do
    [[ -f $bin && -x $bin ]] || die "test binary not found or not executable: $bin"
    printf '[perms=755] bin/qsp-test-%s=%s\n' "$(basename "$bin")" "$(realpath "$bin")"
  done
  echo "$END"
} >> "$snip/system_files.custom"
cat >> "$snip/post_start.custom" <<EOF
$BEGIN
echo "QSP-TESTS-BEGIN"
for t in /system/bin/qsp-test-*; do
  echo "QSP-TEST-START \$t"
  \$t
  echo "QSP-TEST-RESULT \$t \$?"
done
echo "QSP-TESTS-END"
$END
EOF

# 2. Build the image.
echo "Building image in $project ..."
read -r -a build_cmd <<< "${QSP_BUILD_CMD:-mkqnximage --build}"
if ! (cd "$project" && "${build_cmd[@]}") > "$out/boot-build.log" 2>&1; then
  tail -20 "$out/boot-build.log" >&2
  die "image build failed: ${build_cmd[*]} (full log: $out/boot-build.log)"
fi
for f in output/ifs.bin output/disk-qemu.vmdk; do
  [[ -f $project/$f ]] || die "expected build output missing: $project/$f"
done

# 3. Boot headless. snapshot=on keeps the disk image unchanged by the test boot.
log="$out/boot-console.log"
: > "$log"
echo "Booting QNX in QEMU ($qemu ${machine[*]}, timeout ${timeout_s}s) ..."
disk="file=$project/output/disk-qemu.vmdk,id=drv0,snapshot=on"
if [[ -n ${QSP_QEMU_DISK_DEVICE:-} ]]; then
  disk_args=(-drive "$disk,if=none" -device "$QSP_QEMU_DISK_DEVICE,drive=drv0")
else
  disk_args=(-drive "$disk,if=$disk_if")
fi
"$qemu" "${machine[@]}" -smp 2 -m 1G -nic none \
  "${disk_args[@]}" "${extra[@]}" \
  -object rng-random,filename=/dev/urandom,id=rng0 -device "${QSP_QEMU_RNG_DEVICE:-virtio-rng-pci},rng=rng0" \
  -display none -monitor none -serial file:"$log" \
  -kernel "$project/output/ifs.bin" &
qemu_pid=$!
trap 'kill "$qemu_pid" 2>/dev/null || true' EXIT

boot_status=0
deadline=$((SECONDS + timeout_s))
until grep -aq 'QSP-TESTS-END' "$log"; do
  if ! kill -0 "$qemu_pid" 2>/dev/null; then
    echo "QEMU exited before the tests finished." >&2; boot_status=2; break
  fi
  if (( SECONDS >= deadline )); then
    echo "Timed out after ${timeout_s}s waiting for the tests." >&2; boot_status=2; break
  fi
  sleep 2
done
kill "$qemu_pid" 2>/dev/null || true
wait "$qemu_pid" 2>/dev/null || true
trap - EXIT

# 4. Report.
mapfile -t results < <(grep -a '^QSP-TEST-RESULT ' "$log" | tr -d '\r')
passed=0 failed=0 json_items=()
for line in "${results[@]}"; do
  read -r _ path code <<< "$line"
  name=${path##*/qsp-test-}
  if [[ $code == 0 ]]; then
    passed=$((passed + 1)); echo "PASS  $name"
  else
    failed=$((failed + 1)); echo "FAIL  $name (exit $code)"
  fi
  json_items+=("{\"name\":\"$name\",\"exit\":$code}")
done
expected=$#
if (( ${#results[@]} < expected && boot_status == 0 )); then
  echo "Only ${#results[@]} of $expected tests reported a result." >&2; boot_status=2
fi

items=$(IFS=,; echo "${json_items[*]:-}")
printf '{"passed":%d,"failed":%d,"expected":%d,"boot_ok":%s,"tests":[%s]}\n' \
  "$passed" "$failed" "$expected" "$([[ $boot_status == 0 ]] && echo true || echo false)" "$items" \
  > "$out/boot-test.json"
# JUnit XML, which CI systems show as test results; each test's console output attached.
xml_escape() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'; }
{
  echo '<?xml version="1.0" encoding="UTF-8"?>'
  printf '<testsuite name="qnx-boot-test" tests="%d" failures="%d" errors="%d">\n' \
    "$expected" "$failed" "$(( expected - passed - failed ))"
  for line in "${results[@]}"; do
    read -r _ path code <<< "$line"
    name=$(printf '%s' "${path##*/qsp-test-}" | xml_escape)
    output=$(tr -d '\r' < "$log" | awk -v p="$path" '
      $0 == "QSP-TEST-START " p {on=1; next}
      index($0, "QSP-TEST-RESULT " p " ") == 1 {on=0}
      on' | xml_escape)
    printf '  <testcase classname="qnx" name="%s">\n' "$name"
    if [[ $code != 0 ]]; then
      printf '    <failure message="exit status %s">%s</failure>\n' "$code" "$output"
    fi
    printf '    <system-out>%s</system-out>\n  </testcase>\n' "$output"
  done
  if (( boot_status != 0 )); then
    echo '  <testcase classname="qnx" name="boot"><error message="QNX did not finish booting the tests; see boot-console.log"/></testcase>'
  fi
  echo '</testsuite>'
} > "$out/boot-test.xml"

echo "Console log: $log"
echo "Summary: $passed passed, $failed failed, $expected expected"

if (( boot_status != 0 )); then exit "$boot_status"; fi
if (( failed > 0 )); then exit 1; fi
exit 0
