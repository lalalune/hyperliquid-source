#!/bin/bash
set -euo pipefail
out=${1:?fresh output}
deps=${2:?locked dependency directory}
src=${3:?proxy probe}
mkdir "$out"
d=$deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency=$deps/release/deps -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on --out-dir "$out" -Ccodegen-units=16)
for lib in serde const_hex alt_u256 bytes chrono serde_json rmp_serde tikv_jemallocator; do
 f=("$d"/lib"$lib"-*.rlib)
 test "${#f[@]}" = 1
 cfg+=(--extern "$lib=${f[0]}")
done
crate=node115_alt_trading_action_deserialize
sed '/^fn main() {/a\    black_box(std::ptr::drop_in_place::<Box<Action>> as unsafe fn(*mut Box<Action>));' "$src/main.rs" > "$out/main.rs"
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$src/lib$crate.rlib" -Clto=thin -Csave-temps -Cllvm-args=-threads=4 -Cllvm-args=-import-instr-limit=200 "$out/main.rs"
