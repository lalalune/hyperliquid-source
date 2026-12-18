#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
deps=$2
h=research/work-items/RE-012-node115-file-mod-time-tracker/harness
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --locked --offline --release -j2 \
    --manifest-path "$h/Cargo.toml" --features serde_json/unbounded_depth --target-dir "$deps/reader"
h=research/work-items/RE-001-node115-foundation-blocking
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 cargo +1.95.0 build --locked --offline --release -j2 \
    --manifest-path "$h/Cargo.toml" --target-dir "$deps/tokio"
lib="$deps/reader/release/deps"
t="$deps/tokio/release/deps"
jem=("$lib"/libtikv_jemallocator-*.rlib)
tokio=("$t"/libtokio-*.rlib)
test "${#jem[@]}" = 1
test "${#tokio[@]}" = 1
mkdir -p "$out"
args=(+1.95.0 --edition=2024 -O -Coverflow-checks=yes -Ccodegen-units=4
      --extern "tokio=${tokio[0]}" -L "dependency=$t")
rustc "${args[@]}" --crate-type=rlib "$p/up.rs" --out-dir "$out"
build() {
    mode=$1
    shift
    mkdir -p "$out/$mode"
    rustc "${args[@]}" --extern "up=$out/libup.rlib" --extern "tikv_jemallocator=${jem[0]}" \
        -L "dependency=$lib" --crate-type=cdylib -Clto=thin -Csave-temps "$p/nested.rs" \
        --out-dir "$out/$mode" "$@"
}
build tree
build deque --cfg entry -Cllvm-args=-inline-threshold=225
build channels -Cllvm-args=-inline-threshold=300 -Cllvm-args=-rotation-max-header-size=4
build flat --cfg flat
build eager --cfg entry
build iterator -Ccodegen-units=3
build vector --cfg entry --cfg vector -Cllvm-args=-inline-threshold=225
