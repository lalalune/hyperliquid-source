#!/usr/bin/env bash
# Two clean offline builds of the harness, compared with node #115, plus unit tests. --generate writes the records.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"
p=research/work-items/RE-004-i3908-margin-table-insert
mkdir -p work
out=$(mktemp -d "$root/work/margintab.XXXXXXXX")
trap 'rm -rf "$out"' EXIT
rustc +1.95.0 -V
(cd "$p" && sha256sum harness/*.rs harness/l1_map/*.rs)
build() { # DIR RUSTC-ARGS..: the bin step stops before the link, whose allocator symbols are undefined
    mkdir "$out/$1"
    local opts=(--edition 2021 -C opt-level=3 -C overflow-checks=yes --out-dir "$out/$1" -L "dependency=$out/$1")
    local lib=(-C linker-plugin-lto -C codegen-units=16 --crate-type rlib)
    rustc +1.95.0 "${opts[@]}" "${lib[@]}" --crate-name base "$p/harness/base.rs"
    rustc +1.95.0 "${opts[@]}" "${lib[@]}" --crate-name l1 --extern "base=$out/$1/libbase.rlib" "$p/harness/l1.rs"
    rustc +1.95.0 "${opts[@]}" "${@:3}" -C lto=thin --extern "base=$out/$1/libbase.rlib" --extern "l1=$out/$1/libl1.rlib" "$2"
}
build first "$p/harness/main.rs" -C save-temps -C linker=true & a=$!
build second "$p/harness/main.rs" -C save-temps -C linker=true & b=$!
{ build t "$p/harness/tests.rs" --test; "$out/t/tests" --quiet; } 2>&1 | sed 's/finished in .*/finished/' & t=$!
wait $a; wait $b; wait $t
python3 "$p/census.py" --build "$out/first" "$@"
python3 "$p/census.py" --build "$out/second"
