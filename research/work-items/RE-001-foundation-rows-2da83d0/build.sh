#!/usr/bin/env bash
# MIT. Compile only. Run at repository root with a fresh output path.
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != native ]; }; then
    echo "usage: $0 <arg1> [native]" >&2
    exit 2
fi
p=$(dirname "$0")
out=$1
cfg=()
if [[ ${2:-} = native ]]; then cfg=(--cfg native); fi
mkdir "$out"
cp "$p/rows.rs" "$out/"
sed "s/rows.windows(2).any(|pair| pair\\[0\\].0 == pair\\[1\\].0)/rows.array_windows().any(|[a, b]| a.0 == b.0)/" src/node115-base/src/l1_map.rs > "$out/l1_map.rs"
grep -q "rows.array_windows()" "$out/l1_map.rs"
vendor=src/node115-l1-block-number-precompile/vendor
old=research/work-items/RE-001-node115-l1map-composite-rows
rust=(rustc +1.95.0 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=on -Ccodegen-units=16 --out-dir "$out" -Csymbol-mangling-version=v0)
"${rust[@]}" --edition=2021 --crate-name ruint_macro --crate-type=proc-macro --extern proc_macro "$vendor/ruint-macro-1.2.1/src/lib.rs"
rust+=(--edition=2024 -L "dependency=$out")
"${rust[@]}" --crate-name ruint --crate-type=lib -Clinker-plugin-lto --extern "ruint_macro=$out/libruint_macro.so" "$vendor/ruint-1.21.1/src/lib.rs"
"${rust[@]}" --crate-type=lib -Clinker-plugin-lto --extern "ruint=$out/libruint.rlib" "${cfg[@]}" "$out/rows.rs"
"${rust[@]}" --crate-type=cdylib -Clto=thin -Csave-temps --extern "rows=$out/librows.rlib" "$old/driver.rs"
