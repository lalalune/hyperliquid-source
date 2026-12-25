#!/usr/bin/env bash
# Static compilation only. RocksDB bindings are sufficient for both probes.
set -euo pipefail
q=research/work-items/RE-009-i3910-account-link
a=research/work-items/RE-009-i3910-account-visitor
p=research/work-items/RE-009-i3910-pinned-account-read
d=research/work-items/RE-009-node115-db-table-delete
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true PYTHONDONTWRITEBYTECODE=1
rustc +1.95.0 -Vv
cargo +1.95.0 -V
mkdir -p work
out=$(mktemp -d "$PWD/work/account-link.XXXXXXXX")
echo "$out"
echo "7010a31b79d2089fe6e4e90780ae66a4b87c02304eaf2c2e46960d53e015ecc2  $d/Cargo.lock" | sha256sum -c -
mkdir -p "$out"/{pin,contract,body,probe/src}
cp -r "$d"/{Cargo.toml,Cargo.lock,rocks-sys} "$out/probe"
cp "$p/main.rs" "$out/probe/src/main.rs"
export CARGO_TARGET_DIR=$out/target
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
cargo +1.95.0 build --offline --locked --release -j1 --manifest-path "$d/Cargo.toml"
libs=$CARGO_TARGET_DIR/release/deps
args=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$libs")
for pkg in revm_bytecode serde rmp_serde; do
    files=("$libs"/lib"$pkg"-*.rlib)
    test "${#files[@]}" -eq 1
    args+=(--extern "$pkg=${files[0]}")
done
rustc +1.95.0 "${args[@]}" -Ccodegen-units=16 -Cembed-bitcode=yes --crate-name account --crate-type rlib "$a/account.rs" -o "$out/libaccount.rlib"
rustc +1.95.0 "${args[@]}" -Ccodegen-units=16 -Cllvm-args=-threads=1 -Clto=thin -Csave-temps --extern account="$out/libaccount.rlib" "$a/main.rs" -o "$out/reader"
cp "$out"/reader.libaccount.*.rcgu.o "$out/body/"
cargo +1.95.0 rustc --locked --release --offline -j1 --manifest-path "$out/probe/Cargo.toml" -- -Ccodegen-units=2 -Cllvm-args=-threads=1
cp "$libs"/db_table_delete-*.db_table_delete.*.rcgu.o "$out/pin/"
files=("$libs"/libtikv_jemallocator-*.rlib)
test "${#files[@]}" -eq 1
rustc +1.95.0 "${args[@]}" -Ccodegen-units=8 -Clto=thin -Csave-temps -Cllvm-args=-threads=1 --extern "tikv_jemallocator=${files[0]}" "$q/error.rs" -o "$out/error"
cp "$out"/error.error.*.rcgu.o "$out"/error.revm_bytecode-*.rcgu.o "$out/contract/"
python3 "$q/extract.py" "$out" "$out/compiler.json"
python3 "$q/verify.py" --compiler "$out/compiler.json"
