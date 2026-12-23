set -eu
lib=$1/release
p=$(dirname "$0")
q=research/work-items/RE-002-node115-wave20-vendored-deps-census/harness
cargo +1.95.0 build --offline --locked --release -j5 --manifest-path "$q/Cargo.toml" \
    --target-dir "$2/lib" -p indexmap@2.7.1
for u in 16 4; do
    out=$2/$u
    mkdir -p "$out"
    rustc +1.95.0 -O --edition=2024 --crate-type=cdylib -Clto=thin -Csave-temps \
        --cfg extra -Cllvm-args=-import-instr-limit=45 -Ccodegen-units="$u" -Coverflow-checks=yes --extern "tikv_jemallocator=$lib/libtikv_jemallocator.rlib" \
        -L "dependency=$lib/deps" --extern "indexmap=$2/lib/release/libindexmap.rlib" \
        -L "dependency=$2/lib/release/deps" "$p/field.rs" --out-dir "$out"
done
