#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-012-node115-startup-end-height-rebuild/probe
lib=$1/target/release/deps
out=$2
mkdir "$out"
cp "$p/node/src/startup.rs" "$out"
cp "$(dirname "$0")/${3:-visor_time_lock}.rs" "$out/visor_time_lock.rs"
printf 'pub mod startup; pub mod visor_time_lock;\n' >"$out/lib.rs"
sed '/fn main() {/a\    black_box(node::visor_time_lock::collect as *const ());' "$p/hl/src/main.rs" >"$out/main.rs"
flags=(--edition=2021 --remap-path-prefix="$out=probe" -C opt-level=3 -C overflow-checks=on -C llvm-args=-threads=2 --out-dir "$out" -L "dependency=$lib")
base=("$lib"/libbase-*.rlib)
anyhow=("$lib"/libanyhow-*.rlib)
alloc=("$lib"/libtikv_jemallocator-*.rlib)
test "${#base[@]}${#anyhow[@]}${#alloc[@]}" = 111
rustc +1.95.0 --crate-name node "$out/lib.rs" "${flags[@]}" --crate-type lib -C linker-plugin-lto -C codegen-units=2 -C symbol-mangling-version=v0 --extern base="$base" --extern anyhow="$anyhow"
rustc +1.95.0 --crate-name hl "$out/main.rs" "${flags[@]}" -C lto=thin -C llvm-args=-phi-node-folding-threshold=0 -C linker=true -C save-temps --extern base="$base" --extern node="$out/libnode.rlib" --extern tikv_jemallocator="$alloc"
