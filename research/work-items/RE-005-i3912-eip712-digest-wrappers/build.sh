#!/usr/bin/env bash
set -euo pipefail
d=research/work-items/RE-005-i3912-eip712-digest-wrappers
build="${1:-work/i3912/eip712-digest-wrappers-build}"
TYPED_SRC=research/work-items/RE-005-i3912-eip712-struct-hash-bytes/typed.rs DRIVER_SRC=${DRIVER_SRC:-$d/driver.rs} \
    bash research/work-items/RE-005-i3912-eip712-struct-hash-fields/build.sh "$build"
for rep in 1 2; do "$build/$rep/e712drv" 2> "$build/$rep/digests.txt" > /dev/null; wc -l < "$build/$rep/digests.txt"; done
