#!/bin/bash
# Two builds of the patched harness and one control. Usage: build.sh [out-dir]
# Control: the harness reads a FeeTracker from text and from bytes, so each drop has two callers.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$p/../../.." && pwd)
out=${1:-$root/work/fees-tracker-json-reader}
rm -rf "$out/src"
mkdir -p "$out/src"
out=$(cd "$out" && pwd)
ln -sfn "$root/research/work-items/RE-001-node115-alt-indexmap-dupkey-visitors" "$out/RE-001-node115-alt-indexmap-dupkey-visitors"
z=/home/ubuntu/hl/code_Mainnet/z_vendor
vendor=$root/src/node-runtime/vendor
export CARGO_INCREMENTAL=0
flags="-C save-temps --remap-path-prefix=$root/src/global-constants/vendor/serde_json-1.0.152=$z/serde_json"
flags+=" --remap-path-prefix=$vendor/serde_core-1.0.229=$z/serde_core"
flags+=" --remap-path-prefix=$root/src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2=$z/hashbrown-0.15.2"
# The harness declares jemalloc's symbols and never runs, so they stay undefined in its executable.
export RUSTFLAGS="$flags -C link-arg=-Wl,--unresolved-symbols=ignore-all"
cp -r "$root/research/work-items/RE-002-node115-serde-family-b/harness" "$out/src/json"
patch -s -d "$out/src/json" -p2 <"$root/research/work-items/RE-004-fees-tracker-readers/bytes.patch"
patch -s -d "$out/src/json" -p2 <"$p/json.patch"
sed -i "s#\"\\(\\.\\./\\)\\{4\\}src/#\"$root/src/#" "$out/src/json/Cargo.toml"
for run in a b control; do
    features=family_b/json,family_b/walk_fees
    [ "$run" = control ] || features+=,family_b/one_reader
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 cargo +1.95.0 build --release --locked --offline \
        --manifest-path "$out/src/json/Cargo.toml" --target-dir "$out/json-$run" --features "$features" \
        >"$out/json-$run.log" 2>&1
    find "$out/json-$run" -name "*.bc" -delete
done
