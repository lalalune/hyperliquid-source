#!/usr/bin/env bash
set -euo pipefail
d=research/work-items/RE-005-i3912-pretty-trailing-stop
out=${1:?fresh directory under work}
base=work/i3912fresh
target=x86_64-unknown-linux-gnu
dep=$base/deps/$target/release/deps
host=$base/deps/release/deps
mkdir "$out" "$out/ordinary"
mkdir "$out/json"
cp -r "$base/json/src" "$out/json/"
src=$out/json/src/ser.rs
echo "b16bd4d659613d02191bd8467e3e66e712a8dade5aa1a10131f382e2b3a43791  $src" | sha256sum -c -
# Restore the unconditional indent loop inside the has_value arm.
sed -i '2052d;2054d' "$src"
sed '/type Compound/,/black_box(<Compound/d' "$d/driver.rs" > "$out/ordinary/driver.rs"
rustc +1.95.0 --version
sha256sum "$src" "$out/ordinary/driver.rs"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" -L "dependency=$dep")
args=()
for name in serde_core itoa memchr zmij; do
    args+=(--extern "$name=$(echo "$dep"/lib"$name"-*.rlib)")
done
rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type lib -Cembed-bitcode=yes \
    --remap-path-prefix="$out/json=pretty-trailing" "${args[@]}" \
    --cfg 'feature="raw_value"' --cfg 'feature="std"' --cfg 'feature="unbounded_depth"' \
    --cfg 'fast_arithmetic="64"' --out-dir "$out/json" "$out/json/src/lib.rs"
rustc +1.95.0 "${flags[@]}" -Clto=off -Csave-temps --crate-name tagged_arm_rmp \
    --extern "serde_json=$out/json/libserde_json.rlib" --extern "serde=$base/serde/libserde.rlib" \
    --extern tikv_jemallocator=$(echo "$dep"/libtikv_jemallocator-*.rlib) -L "dependency=$host" \
    --out-dir "$out/ordinary" "$out/ordinary/driver.rs" -Ccodegen-units=1 -Cllvm-args=-inlinehint-threshold=225
