#!/usr/bin/env bash
# RE-001 #3906 / RE-002 #11364. Offline Rust probes for the two margin paths.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
p=research/work-items
mkdir -p work
out=$(mktemp -d "$PWD/work/margin-frames.XXXXXXXX")
echo "$out"
core="$PWD/src/node-runtime/vendor/serde_core-1.0.229"
export CARGO_INCREMENTAL=0
export CARGO_ENCODED_RUSTFLAGS="-Csymbol-mangling-version=v0"$'\x1f'"--remap-path-prefix=$core=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core"
cargo +1.95.0 build --manifest-path "$p/RE-001-node115-foundation-stream-rows/Cargo.toml" \
    --offline --release --locked -j3 --target x86_64-unknown-linux-gnu --target-dir "$out/deps"
bash "$p/RE-001-foundation-margin-json/build.sh" "$out/margin-json" "$out/deps"
bash "$p/RE-001-foundation-margin-rmp/build.sh" "$out/margin-rmp" "$out/deps" 3
unset CARGO_ENCODED_RUSTFLAGS
cargo +1.95.0 rustc --release --offline --locked -j3 \
    --manifest-path "$p/RE-001-node115-l1map-hinted-margin-rows/harness/Cargo.toml" \
    --target-dir "$out/hinted" -p l1map_margin_rows -- -Csave-temps -Csymbol-mangling-version=v0 -Clinker=true
RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0" cargo +1.95.0 build --release --offline --locked --features second --manifest-path "$p/RE-001-i3912-p06-l1map-readers-prealloc/harness/Cargo.toml" -j3 --target-dir "$out/prealloc"
python3 -B "$p/RE-002-i11364-unwind-sweep-foundation-margin-readers/replay.py" --objects "$out" "$@"
