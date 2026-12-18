#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
deps=$2
reader=research/work-items/RE-012-node115-file-mod-time-tracker/harness
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --locked --offline --release -j2 \
    --manifest-path "$reader/Cargo.toml" --features serde_json/unbounded_depth --target-dir "$deps/reader"
lib="$deps/reader/release/deps"
jem=("$lib"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
mkdir -p "$out"
flags=(+1.95.0 --edition=2024 -O -Ccodegen-units=1 -Coverflow-checks=yes)
rustc "${flags[@]}" --crate-type=rlib research/work-items/RE-001-node115-connection-captures/shared.rs --out-dir "$out"
rustc "${flags[@]}" --crate-type=rlib "$p/channels.rs" --out-dir "$out"
for mode in normal wrong swap write_state borrow_only; do
    rustc "${flags[@]}" --crate-type=staticlib --extern shared="$out/libshared.rlib" \
        --extern "tikv_jemallocator=${jem[0]}" -L "dependency=$lib" --cfg "$mode" \
        --emit=obj --extern channels="$out/libchannels.rlib" "$p/rpc.rs" -o "$out/$mode.o"
done
