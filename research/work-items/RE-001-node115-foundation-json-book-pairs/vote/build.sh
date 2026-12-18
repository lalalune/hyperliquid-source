#!/usr/bin/env bash
set -eu
out=$1
deps=$2
mkdir "$out"
d=$deps/x86_64-unknown-linux-gnu/release/deps
args=()
for lib in alt_state_decode serde serde_json tikv_jemallocator; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
root=research/work-items/RE-001-node115-foundation-json-unique-key-state
export ORDERED_VOTES="$(cd "$out" && pwd)/ordered.rs"
sed -e "1d" -e "/^pub fn run/d" -e "/PartialOrd/!s/derive(De/derive(De, PartialEq, Eq, PartialOrd, Ord/g" \
    "$root/../RE-008-alt-oracle-hip3-template/harness/l/src/votes.rs" > "$ORDERED_VOTES"
rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 \
    -Ccodegen-units=16 -Cembed-bitcode=yes -Coverflow-checks=on \
    -Csymbol-mangling-version=v0 --out-dir "$out" -L dependency="$d" \
    -L dependency="$deps/release/deps" "${args[@]}" --crate-name row_reads --crate-type rlib "$root/src/lib.rs"
args+=(--extern "row_reads=$out/librow_reads.rlib")
if [ "${3:-}" = control ]; then args+=(--cfg control); fi
rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 \
    -Ccodegen-units=16 -Clto=thin -Csave-temps -Coverflow-checks=on \
    -Csymbol-mangling-version=v0 --out-dir "$out" -L dependency="$d" \
    -L dependency="$deps/release/deps" "${args[@]}" --crate-name book "$(dirname "$0")/book.rs"
