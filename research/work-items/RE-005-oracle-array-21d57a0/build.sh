#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh directory in work}
dir=$(dirname "$0")
mkdir "$out"
bash research/work-items/RE-005-action-box-helpers-21dbcc0/build.sh "$out/base"
d="$out/base/deps/x86_64-unknown-linux-gnu/release/deps"
crate=node115_alt_trading_action_deserialize
args=()
for name in serde serde_json rmp_serde tikv_jemallocator; do
    libs=("$d"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
sed 's/\[Option<Price>; 2\]/(Option<Price>, Option<Price>)/' "$dir/driver.rs" > "$out/tuple.rs"
for mode in driver tuple isolated; do
    src="$dir/driver.rs"
    if [[ $mode == tuple ]]; then src="$out/tuple.rs"; fi
    flags=()
    if [[ $mode == isolated ]]; then flags+=(--cfg isolated); fi
    mkdir "$out/$mode"
    rustc +1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu --remap-path-prefix="$PWD=." \
        -Ldependency="$d" -Ldependency="$out/base/deps/release/deps" -Copt-level=3 -Coverflow-checks=on \
        --out-dir "$out/$mode" -Ccodegen-units=16 --extern "$crate=$out/base/lib$crate.rlib" \
        -Clto=thin -Csave-temps -Cllvm-args=-threads=3 --crate-name oracle_array "${args[@]}" "${flags[@]}" "$src"
done
