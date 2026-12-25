#!/bin/bash
# From repository root. Requires a fresh scratch directory on Linux x86-64.
set -euo pipefail
p=$(dirname "$0")
mkdir "$1"
d=$(realpath "$1")
mkdir "$d/home"
export CARGO_HOME="$d/home"
export CARGO_NET_OFFLINE=true
export RAYON_NUM_THREADS=1
cp -RT research/work-items/RE-006-node115-orderbook-twap-writers/harness "$d/harness"
cp -RT src/node-runtime/vendor/rmp-serde-1.3.0 "$d/rmp-serde-1.3.0"
cp -RT src/node115-db/vendor/rmp-0.8.14 "$d/rmp-0.8.14"
sed -i -e 's|../../../../src/node-runtime/vendor/rmp-serde-1.3.0|../rmp-serde-1.3.0|' \
       -e 's|../../../../src/node115-db/vendor/rmp-0.8.14|../rmp-0.8.14|' \
       -e "s|../../../../src/|$PWD/src/|g" \
       -e "s|../../RE-012-|$PWD/research/work-items/RE-012-|g" "$d/harness/Cargo.toml"

# Match the inlining boundaries of the earlier SpotInfo and timed-row probes.
enc="$d/rmp-serde-1.3.0/src/encode.rs"
sed -i '/^    fn serialize_newtype_struct.*self, name:/i\    #[inline(never)]' "$enc"
sed -i '319i\    #[inline(never)]
335i\    #[inline(never)]' "$enc"
sed -i '/fn serialize_bool(self, v: bool)/i\    #[inline(always)]' "$enc"
rmp="$d/rmp-0.8.14/src"
sed -i -E '/^pub fn write_(array_len|map_len|uint|sint)</i\#[inline(never)]' "$rmp"/encode/{mod,sint,uint}.rs
sed -i '98s/inline/inline(always)/' "$rmp/marker.rs"
sed -i '52s/marker.to_u8()/convert::<W>(marker)/' "$rmp/encode/mod.rs"
cat >>"$rmp/encode/mod.rs" <<'RS'
#[inline(never)]
fn convert<W>(m: Marker) -> u8 { m.to_u8() }
RS
sed -i '/fn write_marker<W:/i\#[inline(always)]' "$rmp/encode/mod.rs"
# Retain the error result on calls to the dynamic string helper. Constant
# fixstr sites still use ordinary optimized writes. The barrier is confined
# to non-fixstr lengths and does not alter any Result.
sed -i -e 's/{write_marker, RmpWrite}/RmpWrite/' \
       -e 's/write_marker(wr, marker)?;/wr.write_u8(marker.to_u8()).map_err(ValueWriteError::InvalidMarkerWrite)?;/' \
       -e 's/    wr.write_bytes(data.as_bytes()).map_err(ValueWriteError::InvalidDataWrite)/    let r = wr.write_bytes(data.as_bytes()).map_err(ValueWriteError::InvalidDataWrite); if data.len() < 32 { r } else { core::hint::black_box(r) }/' \
       "$rmp/encode/str.rs"
cargo +1.95.0 build --lib --offline --locked --release -j1 --manifest-path "$d/harness/Cargo.toml" --target-dir "$d"
deps="$d/release/deps"
flags=(--edition=2021 -A unused -O -Coverflow-checks=yes -Ccodegen-units=2 -Cllvm-args=-threads=1
       -Clto=thin -L "dependency=$deps")
for dep in serde serde_json rmp chrono tikv_jemallocator rmp_serde; do
    lib=("$deps"/lib"$dep"-*.rlib)
    test "${#lib[@]}" = 1
    flags+=(--extern "$dep=${lib[0]}")
done
for variant in base key control literal; do
    out="$d/$variant"
    mkdir "$out"
    cp "$p/ust.rs" "$out"
    mode=base
    case "$variant" in
        key) mode=key ;;
        control) sed -i 's/serialize_field("no",/serialize_field("on",/' "$out/ust.rs" ;;
        literal) sed -i 's/serialize_field("r",/serialize_field("q",/' "$out/ust.rs" ;;
    esac
    rustc +1.95.0 "${flags[@]}" --cfg "$mode" -Csave-temps -Clinker=true --out-dir "$out" "$out/ust.rs"
done
for mode in base key; do
    rustc +1.95.0 "${flags[@]}" --cfg "$mode" --test "$p/ust.rs" -o "$d/test-$mode"
    "$d/test-$mode" --test-threads=1
done
