set -euo pipefail
packet=$(dirname "$0")
out=${1:?fresh work subdirectory}
mkdir "$out"
h=research/work-items/RE-002-node115-sysroot-residual-census/harnesses/rsc_c_sort1
RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_TARGET_DIR="$out" \
    cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu \
    --manifest-path "$h/Cargo.toml" -p tikv-jemallocator
dep=$out/x86_64-unknown-linux-gnu/release
rlib=("$dep"/deps/libtikv_jemallocator-*.rlib)
for pass in a b default; do
    flags=()
    if [[ $pass != default ]]; then flags=(-Cllvm-args=-import-instr-limit=70); fi
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Clto=thin -Ccodegen-units=3 \
        -Csave-temps --extern tikv_jemallocator="${rlib[0]}" -Ldependency="$dep/deps" \
        --emit=obj --crate-type cdylib "$packet/probe.rs" --crate-name sel \
        --out-dir "$out/$pass" "${flags[@]}"
done
