#!/bin/bash
set -euo pipefail
if [ "$#" -ne 3 ]; then
    echo "usage: $0 <arg1> <arg2> <arg3>" >&2
    exit 2
fi
p=$(dirname "$0")
out=$1
mkdir "$out"
src="$out/src"
cp -r research/work-items/RE-001-node115-foundation-smallmap-content-wave5/small_map/src "$src"
sed -i '/    fn visit_map/i\    #[inline(never)]' "$src/de.rs"
# Reuse the MIT wire and conversion model, changing the consuming trait.
sed -e '/^#\[cfg(test)\]/,$d' \
    -e '/^#\[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)\]$/N; /serde(from =/s/, Deserialize//; s/from = "MarginTableSerde", //' \
    -e 's/impl From<MarginTableSerde> for MarginTable/impl Into<MarginTable> for MarginTableSerde/' \
    -e 's/fn from(s: MarginTableSerde) -> Self {/fn into(self) -> MarginTable { let s = self;/' \
    -e '/^impl Into<MarginTable>/,$s/^        Self {/        MarginTable {/' \
    src/node115-risk-margin-table-serde/src/lib.rs >"$out/margin.rs"
cat >>"$out/margin.rs" <<'RS'
impl<'de> Deserialize<'de> for MarginTable {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        MarginTableSerde::deserialize(d).map(Into::into)
    }
}
RS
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
compile "$out/margin.rs" --crate-name margin --crate-type lib --extern "$(library serde)"
compile "$p/rows.rs" --crate-name map_rows --crate-type lib -Ccodegen-units="$3" \
    --extern "$(library serde)" --extern "$(library serde_json)" --extern "$(library rmp_serde)" \
    --extern "margin=$out/libmargin.rlib" --extern "small_map=$out/libsmall_map.rlib"
compile research/work-items/RE-001-foundation-margin-json/src/main.rs --crate-name map_rows_bin --crate-type bin -Ccodegen-units="$3" -Clto=thin -Csave-temps \
    --extern "map_rows=$out/libmap_rows.rlib" --extern "$(library tikv_jemallocator)"
