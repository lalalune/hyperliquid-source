#!/bin/bash
# Two builds of the patched harness and one control. Usage: build.sh [out-dir]
# Control: the same source with 16 codegen units.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$p/../../.." && pwd)
out=${1:-$root/work/fees-content-seq-visitor}
rm -rf "$out/src"
mkdir -p "$out/src"
out=$(cd "$out" && pwd)
ln -sfn "$root/research/work-items/RE-001-node115-alt-indexmap-dupkey-visitors" "$out/RE-001-node115-alt-indexmap-dupkey-visitors"
z=/home/ubuntu/hl/code_Mainnet/z_vendor
vendor=$root/src/node-runtime/vendor
export CARGO_INCREMENTAL=0
flags="-C save-temps --remap-path-prefix=$vendor/serde_core-1.0.229=$z/serde_core"
flags+=" --remap-path-prefix=$root/src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2=$z/hashbrown-0.15.2"
# The harness declares jemalloc's symbols and never runs, so they stay undefined in its executable.
export RUSTFLAGS="$flags -C link-arg=-Wl,--unresolved-symbols=ignore-all"
cp -r "$root/research/work-items/RE-002-node115-serde-family-b/harness" "$out/src/bytes"
patch -s -d "$out/src/bytes" -p2 <"$root/research/work-items/RE-004-fees-tracker-readers/bytes.patch"
sed -i "s#\"\\(\\.\\./\\)\\{4\\}src/#\"$root/src/#" "$out/src/bytes/Cargo.toml"
for run in a b control; do
    units=4
    [ "$run" = control ] && units=16
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units cargo +1.95.0 build --release --locked --offline \
        --manifest-path "$out/src/bytes/Cargo.toml" --target-dir "$out/bytes-$run" --features rmp,content,walk \
        >"$out/bytes-$run.log" 2>&1
    find "$out/bytes-$run" -name "*.bc" -delete
done
