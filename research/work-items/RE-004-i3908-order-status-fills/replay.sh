#!/usr/bin/env bash
# Two clean builds of the fill-summaries harness with overlay/ on top, compared with node #115, plus unit tests.
# The comparison build stops before linking. --generate writes the records.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"
p=research/work-items/RE-004-i3908-order-status-fills
base=research/work-items/RE-004-i3908-fill-summaries/harness
mkdir -p work
out=$(mktemp -d "$root/work/status.XXXXXXXX")
trap 'rm -rf "$out"' EXIT
rustc +1.95.0 -V
mkdir "$out/harness"
cp -r "$base/." "$p/overlay/." "$out/harness"
cd "$out/harness"
sha256sum *.rs l1/src/*.rs l1/src/qtys/*.rs
opts=(--edition 2021 -C opt-level=3 -C overflow-checks=yes)
libs() { # DIR FLAGS..: the two libraries
    local d=$1; shift
    mkdir "$d"
    rustc +1.95.0 "${opts[@]}" "$@" --crate-type rlib --crate-name hl_qa_qtys --out-dir "$d" qtys.rs
    rustc +1.95.0 "${opts[@]}" "$@" -C codegen-units=256 --crate-type rlib --crate-name hl_qa_l1 \
        --extern "hl_qa_qtys=$d/libhl_qa_qtys.rlib" --out-dir "$d" l1/src/lib.rs
}
build() { # linker-plugin-lto leaves cross-module inlining to the final ThinLTO step, as cargo does
    libs "$out/$1" -C linker-plugin-lto
    rustc +1.95.0 "${opts[@]}" -C lto=thin -C save-temps -C linker=true -L "$out/$1" \
        --extern "hl_qa_l1=$out/$1/libhl_qa_l1.rlib" --out-dir "$out/$1" main.rs
}
tests() {
    libs "$out/t"
    rustc +1.95.0 "${opts[@]}" --test -L "$out/t" --extern "hl_qa_l1=$out/t/libhl_qa_l1.rlib" --out-dir "$out/t" main.rs
    "$out/t/main" --quiet 2>&1 | sed 's/finished in .*/finished/'
}
build first & a=$!
build second & b=$!
tests & t=$!
wait $a; wait $b; wait $t
cd "$root"
python3 "$p/census.py" --build "$out/first" "$@"
python3 "$p/census.py" --build "$out/second"
