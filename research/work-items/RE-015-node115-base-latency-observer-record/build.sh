#!/bin/bash
# Build the latency observer harness with rustc 1.95.0 (ThinLTO, release defaults of RE-012).
# Usage: build.sh OUT_DIR [VARIANT.rs]   (writes only below OUT_DIR; VARIANT replaces base/src/histogram.rs in the copy)
# The probe is RE-012-node115-json-line-writer/probe with the files in probe-delta/ laid over it.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUT_DIR [VARIANT.rs]}")
mkdir -p "$out"
rm -rf "$out/probe"
cp -r "$packet/../RE-012-node115-json-line-writer/probe" "$out/probe"
cp -r "$packet/probe-delta/." "$out/probe/"
if [ $# -ge 2 ]; then cp "$2" "$out/probe/base/src/histogram.rs"; fi
cp -r "$packet/../../../src/node115-base/vendor/chrono-0.4.38" "$out/probe/chrono"
cp -r "$packet/../../../src/node-runtime/vendor" "$out/probe/vendor"
cd "$out/probe"
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --release --offline --locked -q
echo "$out/target/release/hl"
