#!/bin/bash
# build.sh state|wires [TARGET_DIR]: offline ThinLTO build of one harness; prints the directory with the optimized objects.
# The objects exist before the final link, so a host without a Linux linker can still produce them.
set -uo pipefail
p=$(cd "$(dirname "$0")" && pwd); h=${1:?state or wires}; out=${2:-$p/../../../work/fam-a-$h}
export CARGO_TARGET_DIR=$out RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd "$p/$h" && cargo +1.95.0 build --release --offline --target x86_64-unknown-linux-gnu -j "${JOBS:-1}") >"${LOG:-/dev/null}" 2>&1
d=$out/x86_64-unknown-linux-gnu/release/deps
find "$d" \( -name '*.bc' -o -name '*no-opt*' \) -delete
n=$(find "$d" -name '*_bin-*.rcgu.o.rcgu.o' | wc -l)
[ "$n" -gt 0 ] || { echo "no optimized objects in $d" >&2; exit 1; }
echo "$d"
