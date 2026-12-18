#!/usr/bin/env bash
set -euo pipefail
src=$(dirname "$0")
out=${1:?fresh directory in work}
mkdir "$out"
export CARGO_TARGET_DIR="$PWD/$out/base"
RUSTFLAGS="-Cmetadata=writer_base -Cembed-bitcode=yes -Coverflow-checks=yes" cargo +1.95.0 build -j5 --manifest-path src/node115-base/Cargo.toml --lib --offline --release --locked
d=$CARGO_TARGET_DIR/release/deps
export CARGO_TARGET_DIR="$PWD/$out/target" RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes"
mkdir "$out/probe"
cp -r research/work-items/RE-009-node115-db-table-delete/{Cargo.toml,Cargo.lock,rocks-sys,src} "$out/probe/"
manifest=$out/probe/Cargo.toml
cargo +1.95.0 update --offline --manifest-path "$manifest" -p bytes --precise 1.11.1
echo "9f8c7118d58cf21f1f81acafa6e44affa97c7717786addbed5e0eab4b6240057  $out/probe/Cargo.lock" | sha256sum -c -
cargo +1.95.0 build --offline --locked --release -j5 --manifest-path "$manifest" -p alloy-primitives -p serde -p revm-bytecode
j=$CARGO_TARGET_DIR/release/deps
serde=$(echo "$j"/libserde-*.rlib)
test -f "$serde"
r=research/work-items/RE-002-node115-reward-serialize-entry
mkdir "$out/json"
cp -r "$r/harness/src" "$r/controls/serde_json-1.0.154"/Cargo.* "$out/json/"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256 cargo +1.95.0 build --offline --locked --release -j5 --manifest-path "$out/json/Cargo.toml" --features serde/rc
sed '/^use std::io/,$d' research/work-items/RE-009-node115-abci-root-node-drop/probe.rs >"$out/allocator.rs"
cp "$src/frame.rs" "$out/"
args=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin
      -L dependency="$d" -L dependency="$j"
      --extern chrono="$(echo "$d"/libchrono-*.rlib)" --extern node115_base="$(echo "$d"/libnode115_base-*.rlib)"
      --extern serde="$serde" --extern alloy_primitives="$(echo "$j"/liballoy_primitives-*.rlib)"
      --extern serde_json="$(echo "$j"/libserde_json-*.rlib)")
rustc +1.95.0 --edition=2024 --crate-type=rlib -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Clinker-plugin-lto "$src/lf.rs" --out-dir "$out"
args+=(--extern lf="$out/liblf.rlib")
for cfg in slot tuple contract; do
    if [[ $cfg == contract ]]; then
        level=160
        args+=( --extern revm_bytecode="$(echo "$j"/librevm_bytecode-*.rlib)")
    else
        level=260
    fi
    mkdir "$out/$cfg"
    if [[ $cfg != tuple ]]; then
        rustc "${args[@]}" -Cllvm-args=-inline-threshold=$level --cfg "$cfg" --test "$out/frame.rs" -o "$out/$cfg/tests"
        (cd "$out/$cfg" && ./tests --test-threads=1)
    fi
    rustc "${args[@]}" -Cllvm-args=-inline-threshold=$level --cfg "$cfg" --crate-type staticlib "$out/frame.rs" -o "$out/$cfg/libframe.a"
    (cd "$out/$cfg"
     mapfile -t objs < <(ar t libframe.a |grep -E 'frame\.(frame\.|lf\.|bytes-).*rcgu\.o$')
     test "${#objs[@]}" -gt 0
     ar x libframe.a "${objs[@]}"
     nm -SC *.o |grep ' [tT] frame::frame$')
done
