#!/usr/bin/env bash
# Two clean offline builds (empty CARGO_HOME) of the harness, compared with node #115, plus unit tests.
# --generate writes bodies.bin and windows.json from the first build.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"
p=research/work-items/RE-004-i3908-spot-product-units
mkdir -p work
out=$(mktemp -d "$root/work/spot-product.XXXXXXXX")
trap 'rm -rf "$out"' EXIT
rustc +1.95.0 -V
(cd "$p" && sha256sum harness/Cargo.lock harness/*/src/*.rs harness/product/src/l1/src/spot_meta.rs)
export RUSTFLAGS="--remap-path-prefix=product/src/l1=l1" CARGO_INCREMENTAL=0
build() {
    local b="$out/$1"
    mkdir -p "$b/cargo-home"
    cd "$p/harness"
    CARGO_HOME="$b/cargo-home" cargo +1.95.0 rustc -j 5 --quiet --release --offline --locked -p product --target-dir "$b/target" -- -C save-temps
}
build first & a=$!
build second & b=$!
(mkdir -p "$out/t/cargo-home"; cd "$p/harness" && CARGO_HOME="$out/t/cargo-home" cargo +1.95.0 test -j 5 --quiet --offline --locked --target-dir "$out/t/target") & t=$!
wait $a; wait $b; wait $t
python3 "$p/census.py" --build "$out/first/target/release/deps" "$@"
python3 "$p/census.py" --build "$out/second/target/release/deps"
cmp <(sha256sum < "$out/first/target/release/product") <(sha256sum < "$out/second/target/release/product") && echo "both builds give the same executable"
