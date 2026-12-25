#!/usr/bin/env bash
# Fresh compiler invocation in one output directory per variant. Never execute app.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
w=$(realpath "${1:?work/name}")
variant=${2:?typed, reverse, erased or threshold}
cgu=${3:-16}
[[ "$cgu" =~ ^[1-9][0-9]*$ ]]
o="$w/$variant"
if [[ "$cgu" != 16 ]]; then o="$o$cgu"; fi
mkdir "$o"
python3 -B "$p/compose.py" "$o" "$variant"
cd "$o"
if [[ "$cgu" == 16 ]]; then echo "$variant"; else echo "$variant final-cgu=$cgu"; fi
sha256sum table.rs row.rs put.rs jem_shim.rs clock.rs
dep="$w/serializer/release/deps"
rock="$w/target/release/deps"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Awarnings)
args=(-L "$dep" -L "$rock" --extern "rocksdb=$(echo "$rock"/librocksdb-*.rlib)")
for lib in serde rmp_serde; do
    found=("$dep"/lib"$lib"-*.rlib)
    test "${#found[@]}" = 1
    args+=(--extern "$lib=${found[0]}")
done
rustc +1.95.0 "${flags[@]}" --crate-type=rlib --crate-name=table -Clinker-plugin-lto \
    -Ccodegen-units=16 "${args[@]}" table.rs
args+=(--extern "table=$o/libtable.rlib")
if [[ "$variant" == threshold ]]; then
    args+=(--cfg ctl_threshold)
fi
rustc +1.95.0 "${flags[@]}" --crate-type=bin --crate-name=row -Ccodegen-units="$cgu" -Clto=thin -Csave-temps \
    -Clink-arg=-Wl,--unresolved-symbols=ignore-all -L "$o" "${args[@]}" row.rs -o app
nm -Sn app | grep -E 'or_insert_with|put_(height|place)|hub_(prefix|key).*' | grep -E 'put_(height|place)|Ahj20_'
