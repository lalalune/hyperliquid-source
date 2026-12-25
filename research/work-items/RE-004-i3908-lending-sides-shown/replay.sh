#!/usr/bin/env bash
# Two clean builds of the harness with rustc alone, compared with node #115, plus unit tests.
# The import limit keeps the tree search out of line, see README.md.
# The comparison build stops before linking: jemalloc is only declared. --generate writes the records.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"
p=research/work-items/RE-004-i3908-lending-sides-shown
mkdir -p work
out=$(mktemp -d "$root/work/sides.XXXXXXXX")
trap 'rm -rf "$out"' EXIT
rustc +1.95.0 -V
(cd "$p" && sha256sum harness/*.rs harness/l1/src/*.rs)
cd "$p/harness"
opts=(--edition 2024 -C opt-level=3 -C overflow-checks=yes)
build() {
    mkdir "$out/$1"
    rustc +1.95.0 "${opts[@]}" -C codegen-units=1 --crate-type rlib --out-dir "$out/$1" base.rs
    rustc +1.95.0 "${opts[@]}" -C codegen-units=16 -C llvm-args=-import-instr-limit=70 -C lto=thin -C save-temps -C linker=true --extern "base=$out/$1/libbase.rlib" --out-dir "$out/$1" main.rs
}
tests() {
    mkdir "$out/t"
    rustc +1.95.0 "${opts[@]}" -C codegen-units=1 --crate-type rlib --out-dir "$out/t" base.rs
    rustc +1.95.0 "${opts[@]}" --test --extern "base=$out/t/libbase.rlib" --out-dir "$out/t" main.rs
    "$out/t/main" --quiet
}
build first & a=$!
build second & b=$!
tests & t=$!
wait $a; wait $b; wait $t
cd "$root"
python3 "$p/census.py" --build "$out/first" "$@"
python3 "$p/census.py" --build "$out/second"
