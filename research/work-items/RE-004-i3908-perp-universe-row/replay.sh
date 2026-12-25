#!/usr/bin/env bash
# Two clean offline builds of the harness, compared with node #115, plus unit tests. --generate writes the records.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"
p=research/work-items/RE-004-i3908-perp-universe-row
mkdir -p work
out=$(mktemp -d "$root/work/unirow.XXXXXXXX")
trap 'rm -rf "$out"' EXIT
rustc +1.95.0 -V
(cd "$p" && sha256sum harness/*.rs)
build() { # DIR RUSTC-ARGS..: the bin step stops before the link, whose allocator symbols are undefined
    mkdir "$out/$1"
    local opts=(--edition 2024 -C opt-level=3 -C overflow-checks=yes --out-dir "$out/$1")
    rustc +1.95.0 "${opts[@]}" -C linker-plugin-lto -C codegen-units=16 --crate-type rlib --crate-name helpers "$p/harness/lib.rs"
    rustc +1.95.0 "${opts[@]}" "${@:2}" --crate-name main --extern "helpers=$out/$1/libhelpers.rlib" "$p/harness/main.rs"
}
build first -C lto=thin -C save-temps -C linker=true & a=$!
build second -C lto=thin -C save-temps -C linker=true & b=$!
{ build t --test -C lto=thin; "$out/t/main" --quiet; } 2>&1 | sed 's/finished in .*/finished/' & t=$!
wait $a; wait $b; wait $t
python3 "$p/census.py" --build "$out/first" "$@"
python3 "$p/census.py" --build "$out/second"
