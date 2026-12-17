#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
b=artifacts/node/115/hl-node
s=src/dex-registry
f=research/work-items/l1-shared-decimal-amount-scaler-115/scaler_cases.tsv
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b
4cd3f6ef4d9c7eb1756352e91e1682d4daca3f6b84bf7af38358636680d3563a  $f" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version | head -1
sha256sum "$b" "$f" "$s"/src/registry{.rs,/{asset,decimal,oracle}.rs} "$s"/Cargo.{toml,lock} src/l1-shared/src/decimal_scaler.rs
readelf -wf "$b" | grep -E 'pc=0*(3c42130|3c42660|421e9d0|446bf60)'
readelf -Wr "$b" | grep -E '^0*(64e6468|64ea6a0|64ea6b0|64ea6a8)'
for range in 446bf88:446bf9d 3c42384:3c423a5 3c426b8:3c42720 421e9d0:421ecb4; do
    objdump -dw -Mintel --start-address=0x${range%:*} --stop-address=0x${range#*:} "$b"
done
d=$(mktemp -d work/dex-scale.XXXXXX)
for profile in debug release; do
    flags=()
    if [[ $profile == release ]]; then flags=(--release); fi
    cargo build -q --offline --locked --manifest-path "$s/Cargo.toml" --target-dir "$d" "${flags[@]}"
    rustc --edition 2021 -O "$p/check.rs" -L dependency="$d/$profile/deps" --extern dex_registry="$d/$profile/libdex_registry.rlib" -o "$d/check"
    "$d/check" <"$f" >"$d/$profile.log"
    tail -1 "$d/$profile.log"
    sha256sum <"$d/$profile.log"
    cargo test -q --offline --locked --manifest-path "$s/Cargo.toml" --target-dir "$d" "${flags[@]}"
done
cmp "$d/debug.log" "$d/release.log"
cat "$d/debug.log"
base=852268183c33358a03cf6ba6f35206f63efb1cd8
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$d"
cargo build -q --locked --offline --manifest-path "$d/$s/Cargo.toml" --target-dir "$d/base"
if rustc --edition 2021 "$p/check.rs" -L dependency="$d/base/debug/deps" --extern dex_registry="$d/base/debug/libdex_registry.rlib" -o "$d/before" 2>"$d/before.log"; then exit 1; fi
grep 'no method named .*register_parsed' "$d/before.log"
