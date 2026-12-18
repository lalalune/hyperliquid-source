#!/usr/bin/env bash
set -euo pipefail
src=$(dirname "$0")
out=$PWD/${1:?new directory under work/}
mkdir "$out"
mkdir "$out/body"
base=research/work-items/RE-009-node115-db-table-delete
echo "7010a31b79d2089fe6e4e90780ae66a4b87c02304eaf2c2e46960d53e015ecc2  $base/Cargo.lock" | sha256sum -c -
export CARGO_TARGET_DIR="$out/target"
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$base/Cargo.toml"
d=$CARGO_TARGET_DIR/release/deps
args=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -L "dependency=$d")
for pkg in revm_bytecode serde rmp_serde; do
    libs=("$d"/lib"$pkg"-*.rlib)
    test "${#libs[@]}" -eq 1
    args+=(--extern "$pkg=${libs[0]}")
done
rustc +1.95.0 "${args[@]}" -Cembed-bitcode=yes --crate-name account --crate-type rlib "$src/account.rs" -o "$out/libaccount.rlib"
rustc +1.95.0 "${args[@]}" -Clto=thin -Csave-temps --extern account="$out/libaccount.rlib" "$src/main.rs" -o "$out/reader"
cp "$out"/reader.libaccount.*.rcgu.o "$out/body/"
nm -S "$out"/body/*.o | grep -E ' [tT] .*(9any_inner|Account.*visit_bytes|Account.*visit_seq|12read_account)17h'
