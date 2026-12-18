#!/usr/bin/env bash
set -euo pipefail
src=$(dirname "$0")
out=${1:?fresh directory below work}
mkdir "$out"
mkdir "$out/probe"
cp -r research/work-items/RE-009-node115-db-table-delete/{Cargo.toml,Cargo.lock,rocks-sys,src} "$out/probe/"
manifest=$out/probe/Cargo.toml
cargo +1.95.0 update --offline --manifest-path "$manifest" -p bytes --precise 1.11.1
echo "9f8c7118d58cf21f1f81acafa6e44affa97c7717786addbed5e0eab4b6240057  $out/probe/Cargo.lock" | sha256sum -c -
export CARGO_TARGET_DIR="$PWD/$out/target"
export RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes"
cargo +1.95.0 build --offline --locked --release -j5 --manifest-path "$manifest" -p rmp-serde -p serde
j=$CARGO_TARGET_DIR/release/deps
sed '/^use std::io/,$d' research/work-items/RE-009-node115-abci-root-node-drop/probe.rs >"$out/allocator.rs"
cp "$src/code.rs" "$out/"
args=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16
      -Cllvm-args=-inline-threshold=100 -Clto=thin -L dependency="$j")
for pkg in serde rmp_serde; do
    args+=(--extern "$pkg=$(echo "$j"/lib$pkg-*.rlib)")
done
for cfg in limited default; do
    extra=()
    if [[ $cfg == limited ]]; then extra+=(-Cllvm-args=-import-instr-limit=50); fi
    mkdir "$out/$cfg"
    rustc "${args[@]}" "${extra[@]}" --crate-type staticlib "$out/code.rs" -o "$out/$cfg/libcode.a"
    (cd "$out/$cfg"
     mapfile -t objs < <(ar t libcode.a | grep -E 'code\.(code\.|bytes-).*rcgu.o$')
     test "${#objs[@]}" -gt 0
     ar x libcode.a "${objs[@]}"
     nm -SC *.o | grep ' [tT] .*EvmTxLookup.*serialize$')
done
rustc "${args[@]}" --test "$out/code.rs" -o "$out/tests"
"$out/tests" --test-threads=1
