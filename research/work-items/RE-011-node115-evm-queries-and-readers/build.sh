# Usage: bash build.sh [OUT]. Rust 1.95.0, locked offline dependencies, no final link.
set -eu
p=$(cd "$(dirname "$0")" && pwd)
w=${1:-work/evm-queries-readers}
mkdir -p "$w"
w=$(cd "$w" && pwd)
RUSTFLAGS=-Csave-temps CARGO_INCREMENTAL=0 cargo +1.95.0 build --offline --locked --release \
    --manifest-path research/work-items/RE-012-node115-rate-reload/Cargo.toml \
    --target-dir "$w/deps" -p anyhow -p tikv-jemallocator
d=$w/deps/release/deps
compile() {
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 \
        -L dependency="$d" --extern anyhow="$(echo "$d"/libanyhow-*.rlib)" \
        --extern tikv_jemallocator="$(echo "$d"/libtikv_jemallocator-*.rlib)" "$@"
}
for run in first second; do
    out=$w/$run
    mkdir -p "$out"
    compile --crate-type=cdylib -Clto=thin -Clinker=true -Csave-temps --out-dir "$out" "$p/probe.rs"
    compile --crate-type=rlib -Cembed-bitcode=yes --out-dir "$out" "$p/engine.rs"
    compile --extern engine="$out/libengine.rlib" --crate-type=cdylib -Clto=thin -Clinker=true \
        -Csave-temps --out-dir "$out" "$p/read.rs"
done
compile --test "$p/probe.rs" -o "$w/probe-tests"
compile --extern engine="$w/first/libengine.rlib" --test "$p/read.rs" -o "$w/read-tests"
"$w/probe-tests"
"$w/read-tests"
