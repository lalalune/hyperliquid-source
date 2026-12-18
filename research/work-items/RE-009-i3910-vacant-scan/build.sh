#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh work directory}
mkdir "$out"
mkdir -p "$out/probe/src"
cp -r research/work-items/RE-009-node115-db-table-delete/{Cargo.toml,Cargo.lock,rocks-sys} "$out/probe/"
export CARGO_TARGET_DIR="$PWD/$out/target"
export RUSTFLAGS=""
args=(--offline --release --locked -j4 --manifest-path "$out/probe/Cargo.toml")
cp research/work-items/RE-009-i3910-iterator-status/main.rs "$out/probe/src/main.rs"
cargo +1.95.0 build "${args[@]}" -p rocksdb -p tikv-jemallocator -p alloy-primitives
d=$CARGO_TARGET_DIR/release/deps
alloy=("$d"/liballoy_primitives-*.rlib)
test "${#alloy[@]}" = 1
src=$(dirname "$0")
rustc +1.95.0 --edition 2021 --test "$src/rule.rs" -o "$out/tests"
"$out/tests" --test-threads=1
for cfg in account contract slot inline_slot;do
 dir="$out/$cfg"
 mkdir "$dir"
 flags=(--cfg "$cfg")
 if [[ $cfg == inline_slot ]]; then flags+=(--cfg slot); fi
 rustc +1.95.0 -Copt-level=3 -Cllvm-args=-unswitch-threshold=0 -Cjump-tables=no -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin --crate-type staticlib --edition 2021 -L dependency="$d" --extern tikv_jemallocator="$(echo "$d"/libtikv_jemallocator-*.rlib)" --extern rocksdb="$(echo "$d"/librocksdb-*.rlib)" --extern alloy_primitives="${alloy[0]}" "${flags[@]}" "$src/entry.rs" -o "$dir/probe.a"
 (cd "$dir"
  mapfile -t objs < <(ar t probe.a | grep -E '^probe\.entry\..*rcgu.o$')
  ar x probe.a "${objs[@]}"
  nm -SC *.o | grep -E ' [Tt] .*::or_insert_with$')
done
