#!/usr/bin/env bash
set -euo pipefail
d=$(dirname "$0")
out=${1:?completed build directory}
deps="$out/deps/x86_64-unknown-linux-gnu/release/deps"
args=()
for name in serde_json node115_alt_trading_action_serialize serde rmp_serde rmp tikv_jemallocator; do
    libs=("$deps"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1 && test -f "${libs[0]}" || exit 1
    args+=(--extern "$name=${libs[0]}")
done
mkdir "$out/amount-control"
sed 's/{Nonce, Text}/{Amount, Nonce, Text}/;/pub struct SpotSendAction/,$s/pub amount: Text/pub amount: Amount/' "$d/driver.rs" >"$out/amount-control/driver.rs"
test "$(grep -c 'pub amount: Amount' "$out/amount-control/driver.rs")" = 2
rustc +1.95.0 --remap-path-prefix="$out=pretty-sends" --edition=2021 -Copt-level=3 -Coverflow-checks=yes \
    --target x86_64-unknown-linux-gnu -L "dependency=$deps" -Clto=thin -Csave-temps --crate-name tagged_arm_rmp \
    "${args[@]}" -L "dependency=$out/deps/release/deps" --out-dir "$out/amount-control" \
    "$out/amount-control/driver.rs" -Ccodegen-units=16 -Cllvm-args=-inline-threshold=125
nm -S --radix=d -C "$out/amount-control/tagged_arm_rmp" | grep -E 'arms::.*Action>::serialize'
