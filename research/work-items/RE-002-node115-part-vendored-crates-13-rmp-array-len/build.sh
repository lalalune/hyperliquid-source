#!/bin/bash
set -euo pipefail
# Compile the packet harness (copy of RE-002-i3929-l1map-rmp-sequences plus ring_c::layouts) into a new directory
# with 2 codegen units for the harness crates (wrapper units.sh of RE-001-node115-unit-sweep). No execution.
p=research/work-items/RE-002-node115-part-vendored-crates-13-rmp-array-len
t="$(realpath -m "${1:?usage: build.sh NEW_DIRECTORY}")"
mkdir -p "$t"
cp -r "$p/harness/." "$t/h"
CARGO_INCREMENTAL=0 SWEEP_UNITS=2 RUSTC_WRAPPER="$PWD/research/work-items/RE-001-node115-unit-sweep/units.sh"   CARGO_TARGET_DIR="$t/target" cargo +1.95.0 build --release --locked --manifest-path "$t/h/Cargo.toml"
for o in "$t"/target/release/deps/hl_node115_l1seq_bin-*.rcgu.o; do
  nm -S --defined-only "$o" | grep -E "write_array_len17|MaybeUnknownLengthCompound.*SerializeSeq.*3end17" || true
done
