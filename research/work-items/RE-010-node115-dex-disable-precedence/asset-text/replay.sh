#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
b=artifacts/node/115/hl-node
s=src/dex-registry
f=research/work-items/l1-shared-f64-to-decimal-115
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b
c74fc97a00e6f63858ecc58e7ff49b200938459020055cd9045e0765ac2f9f2a  $f/caller_cases.tsv
682a76c86b62173c355d5cb310c7080bacf1d2ea036281645906d3c8e5c0c555  $f/kernel_cases.tsv
4cd3f6ef4d9c7eb1756352e91e1682d4daca3f6b84bf7af38358636680d3563a  research/work-items/l1-shared-decimal-amount-scaler-115/scaler_cases.tsv" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version | head -1
sha256sum "$b" "$p"/{Cargo.toml,Cargo.lock,check.rs} "$s"/src/registry/{asset,decimal}.rs "$s"/tests/registration_pair.rs src/node115-f64-decimal/src/lib.rs src/hl-node/vendor/rust_decimal-1.36.0/src/{decimal,str}.rs
readelf -wf "$b" | grep -E 'pc=0*(3c42130|43099f0|5c43c60|5c44210|16876b0)'
readelf -Wr "$b" | grep -E '^0*(64e4e60|64e95c0|64e0048)'
for range in 3c42283:3c422f9 43099f0:4309be6 5c44210:5c442e2; do
    objdump -dw -Mintel --start-address=0x${range%:*} --stop-address=0x${range#*:} "$b"
done
d=$(mktemp -d work/dex-text.XXXXXX)
base=5e66f50ac629f4f4179f2c428f1bcdab955385dc
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$d"
cargo build -q --locked --offline --manifest-path "$d/$s/Cargo.toml" --target-dir "$d/base"
if rustc --edition 2021 --crate-type lib "$s/tests/registration_pair.rs" --test -L dependency="$d/base/debug/deps" --extern dex_registry="$d/base/debug/libdex_registry.rlib" -o "$d/before" 2>"$d/before.log"; then exit 1; fi
grep 'no method named .*register_text' "$d/before.log"
for profile in debug release; do
    flags=()
    if [[ $profile == release ]]; then flags=(--release); fi
    cargo run -q --offline --locked --manifest-path "$p/Cargo.toml" --target-dir "$d" "${flags[@]}" <"$f/caller_cases.tsv" >"$d/$profile.log"
    sha256sum <"$d/$profile.log"
    cargo test -q --offline --locked --manifest-path "$s/Cargo.toml" --target-dir "$d" "${flags[@]}"
done
cmp "$d/debug.log" "$d/release.log"
cat "$d/debug.log"
