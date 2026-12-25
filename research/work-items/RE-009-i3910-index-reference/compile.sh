#!/bin/bash
set -euo pipefail
D=$(cd "$1" && pwd)
out="$(realpath -m "$2")"
mode=$3
case "$mode" in
    native|omitted) extra=(-Copt-level=3 -Ccodegen-units=4) ;;
    siblings) extra=() ;;
    *) echo "Expected native, omitted or siblings"; exit 2 ;;
esac
r=research/work-items
block=src/node115-db/archive-block
probe=$r/RE-009-node115-archive-index-read/probe.rs
mkdir -p "$out/$block"
cp "$block"/*.rs "$block"/Cargo.toml "$out/$block/"
cp "$probe" "$out/main.rs"
patch --batch --fuzz=0 -d "$out" -p1 < "$r/RE-009-node115-point-reader-shape/point-match.patch"
patch --batch --fuzz=0 -d "$out/$block" -p0 < "$r/RE-009-i3910-archive-number/lookup.patch"
sed -i 's/prefix: self.blocks.prefix.clone(),/prefix: keys::Prefix(self.blocks.prefix.clone()),/' "$out/$block/reader.rs"
if [[ "$mode" == siblings ]]; then
cat >> "$out/$block/lib.rs" <<'RS'

#[inline(never)]
pub fn skip_sequence(input: &[u8]) -> Result<serde::de::IgnoredAny,rmp_serde::decode::Error> {
    let mut decoder = rmp_serde::Deserializer::from_read_ref(input);
    serde::Deserializer::deserialize_seq(&mut decoder, serde::de::IgnoredAny)
}
RS
sed -i '/fn main() {/a\    black_box(node115_archive_block::skip_sequence as fn(_) -> _);' "$out/main.rs"
else
    sed -i 's/base64::encode(input)/base64::encode_engine(input, \&base64::engine::DEFAULT_ENGINE)/' "$out/$block/stored.rs"
    sed -i '/fn key_prefix(.*self.*{/a\            let n = self.0.len(); debug_assert!(n <= isize::MAX as usize);' "$out/$block/reader.rs"
    sed -i -e '/^mod keys {/d' -e 's/^    pub(crate) struct Prefix/struct Prefix/' \
        -e 's/keys::Prefix/Prefix/g' -e 's/pub(crate) fn key/fn key/' -e '$d' \
        -e 's/crate::stored::encoded_input(input)/encoded_input(input)/g' "$out/$block/reader.rs"
    cat >> "$out/$block/reader.rs" <<'RS'
#[inline(never)]
fn encoded_input(input: &[u8]) -> String {
     base64::encode(input)
}
RS
    sed -i '/fn main() {/a\\    let parts = black_box(vec![vec![0x45u8], vec![0x62u8]]); black_box(black_box(\&parts).concat());\n    admission::exercise_all();' "$out/main.rs"

fi
deps=()
dependencies() {
    local x f id
    local -a files
    for x in "$@"; do
        files=("$D/lib$x"-*.rlib)
        if [[ $x == serde && ${#files[@]} -gt 1 ]]; then
            for f in "${files[@]}"; do
                id=${f##*/lib}
                if python3 -c 'import json,sys
sys.exit("derive" not in json.loads(json.load(open(sys.argv[1]))["features"]))' \
                    "$D/../.fingerprint/${id%.rlib}/lib-serde.json"; then
                    files=("$f")
                    break
                fi
            done
        fi
        [[ ${#files[@]} == 1 && -e ${files[0]} ]]
        deps+=(--extern "$x=${files[0]}")
    done
}
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$D"
    -Cembed-bitcode=yes -Ccodegen-units=16 -Cllvm-args=-threads=1)
dependencies anyhow alloy_consensus alloy_eips alloy_primitives alloy_serde base64 \
    node115_base node115_db node115_rocksdb_checkpoint once_cell rmp_serde serde
krate=node115_archive_block
if [[ "$mode" != siblings ]]; then
    rustc +1.95.0 "${flags[@]}" --crate-type rlib --crate-name node115_archive_block \
        --cfg 'feature="native"' "${deps[@]}" --out-dir "$out" "$block/lib.rs"
    mkdir -p "$out/vendor"
    cp -r src/node115-db/vendor/base64-0.20.0 "$out/vendor/"
    sed -i '/^pub fn encode\(_engine\)\?</s/^/#[inline(always)] /' "$out/vendor/base64-0.20.0/src/encode.rs"
    rustc +1.95.0 --edition=2021 "${flags[@]:1}" --cap-lints=allow --crate-name base64 \
        --cfg 'feature="std"' --cfg 'feature="default"' --crate-type rlib \
        --out-dir "$out" "$out/vendor/base64-0.20.0/src/lib.rs"
    deps=()
    dependencies anyhow alloy_consensus alloy_eips alloy_primitives alloy_serde \
        node115_base node115_db node115_rocksdb_checkpoint once_cell rmp_serde serde bytes serde_json
    deps+=(--extern "node115_archive_block=$out/libnode115_archive_block.rlib" --extern "base64=$out/libbase64.rlib")
    krate=admission
    admission=$r/RE-009-i3910-decode-reference
    cp "$admission"/{admission,tags}.rs "$out/$block/"
    cp "$admission/probe.rs" "$out/$block/lib.rs"
    cat >>"$out/$block/lib.rs" <<'RS'
pub mod index;
pub mod reader;
pub mod stored;
impl EvmArchiveBlock {
    pub fn decode<'de>(input: &'de [u8]) -> Result<Self, rmp_serde::decode::Error> {
        let mut decoder = rmp_serde::Deserializer::from_read_ref(input);
        decoder.set_max_depth(32);
        Self::deserialize(&mut decoder)
    }
}
RS
    sed -i -e 's/checked::CheckedArchiveRow/CheckedArchiveRow/g' "$out/$block"/{stored,reader}.rs
    sed -i 's/node115_archive_block::/admission::/g' "$out/main.rs"
fi
if [[ "$mode" == native ]];then
    dependencies rocksdb
    sed -i '/pub fn exercise_all() {/a\    black_box(rocksdb::DB::get_pinned::<Vec<u8>> as *const ());' "$out/$block/lib.rs"
    sed -i '/pub fn new(hub/i\    #[inline]' "$out/$block/reader.rs"
fi
rustc +1.95.0 "${flags[@]}" --crate-type rlib --crate-name "$krate" \
    --cfg 'feature="native"' --cfg 'feature="archive-index"' "${deps[@]}" \
    --out-dir "$out" "$out/$block/lib.rs" "${extra[@]}"
deps=()
dependencies node115_rocksdb_checkpoint tikv_jemallocator
deps+=(--extern "$krate=$out/lib$krate.rlib")
rustc +1.95.0 "${flags[@]}" --crate-name index_root -L "dependency=$out" \
    -L "native=$D/../../lib" "${deps[@]}" -Csave-temps --out-dir "$out" \
    -Clto=thin -Clink-arg=-Wl,--threads=1 -Clink-arg=-Wl,--reproduce="$out/link.tar" -Clink-arg=-Wl,--unresolved-symbols=ignore-all -Clink-arg=-Wl,--emit-relocs \
    "$out/main.rs" "${extra[@]}"
(
    cd "$out"
    sha256sum main.rs "$block"/{lib,index,reader,stored}.rs index_root
)
nm -SC --radix=d "$out/index_root" | grep -E 'Prefix::key|(archive_block|admission)::(reader|index|stored)|base64::encode::encode|alloc::slice::Concat|rmp_serde::.*::any_inner'
