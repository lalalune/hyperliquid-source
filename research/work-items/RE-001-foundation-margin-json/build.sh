#!/bin/bash
set -euo pipefail
if [ "$#" -ne 2 ]; then
    echo "usage: $0 <arg1> <arg2>" >&2
    exit 2
fi
p=$(dirname "$0")
out=$1
mkdir "$out"
src="$out/src"
cp -r research/work-items/RE-001-node115-foundation-smallmap-content-wave5/small_map/src "$src"
sed -i '/    fn visit_map/i\    #[inline(never)]' "$src/de.rs"
deps="$2/x86_64-unknown-linux-gnu/release/deps"
flags=(--edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0
       -L dependency="$deps" -L dependency="$2/release/deps" -L dependency="$out" --out-dir "$out")
library() {
    local files=("$deps/lib$1"-*.rlib)
    test "${#files[@]}" = 1
    echo "$1=${files[0]}"
}
compile() { rustc +1.95.0 "${flags[@]}" "$@"; }
compile "$src/lib.rs" --crate-name small_map --crate-type lib --extern "$(library serde)"
compile src/node115-risk-margin-table-serde/src/lib.rs --crate-name margin --crate-type lib --extern "$(library serde)"
compile "$p/src/lib.rs" --crate-name map_rows --crate-type lib -Ccodegen-units=6 \
    --extern "$(library serde)" --extern "$(library serde_json)" --extern "$(library rmp_serde)" \
    --extern "margin=$out/libmargin.rlib" --extern "small_map=$out/libsmall_map.rlib"
compile "$p/src/main.rs" --crate-name map_rows_bin --crate-type bin -Ccodegen-units=6 -Clto=thin -Csave-temps \
    --extern "map_rows=$out/libmap_rows.rlib" --extern "$(library tikv_jemallocator)"
