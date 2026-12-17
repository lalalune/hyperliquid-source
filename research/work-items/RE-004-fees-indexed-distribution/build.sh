#!/usr/bin/env bash
set -eu
packet=$(dirname "$0")
crate=src/node115-fees/indexed-credit
dir=work/fees-distribution
cargo +1.95.0 build -j4 --release --offline --locked --manifest-path "$crate/Cargo.toml" --target-dir "$dir/deps"
deps=$dir/deps/release/deps
flags=(+1.95.0 --edition=2021 -O -Coverflow-checks=yes -L "dependency=$deps")
for name in indexmap node115_base node115_assets node115_fees; do
    libs=("$deps/lib$name"-*.rlib)
    test "${#libs[@]}" = 1
    flags+=(--extern "$name=${libs[0]}")
done
# Keep the hash-pinned indexed-credit source intact. Add the method as a child
# module of a temporary copy so it can use the existing private entry operations.
for build in a b; do
    out=$dir/$build
    mkdir -p "$out"
    cp "$crate/src/lib.rs" "$out/lib.rs"
    echo 'pub mod distribution;' >> "$out/lib.rs"
    cp "$packet/distribution.rs" "$out"
    rustc "${flags[@]}" --crate-name ledger --crate-type rlib --emit=obj,link -Ccodegen-units=1 --remap-path-prefix="$out=ledger" "$out/lib.rs" --out-dir "$out"
done
rustc "${flags[@]}" --extern ledger="$dir/a/libledger.rlib" "$packet/fixtures.rs" -o "$dir/fixtures"
cmp "$dir/a/ledger.o" "$dir/b/ledger.o"
