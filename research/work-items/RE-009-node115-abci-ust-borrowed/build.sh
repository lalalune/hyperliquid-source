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

# These edits apply only to the two scratch vendor copies. Expose the
# writer for capacity tests, outline variable-length and integer writers
# and keep the bool append in the row. As in the buffered writer, retain
# a separately callable conversion for general markers. Nil stays constant.
enc="$d/rmp-serde-1.3.0/src/encode.rs"
sed -i -e 's/^struct FallibleWriter(Vec<u8>);/pub struct FallibleWriter(pub Vec<u8>);/' \
       -e '/^    fn serialize_newtype_struct.*self, name:/i\    #[inline(never)]' \
       -e '/fn serialize_bool(self, v: bool)/i\    #[inline(always)]' "$enc"
rmp="$d/rmp-0.8.14/src"
sed -i -E '/^pub fn write_(array_len|map_len|uint|sint|str)</i\#[inline(never)]' "$rmp"/encode/{mod,sint,uint,str}.rs
sed -i '98s/inline/inline(always)/' "$rmp/marker.rs"
sed -i -e 's/wr.write_u8(marker.to_u8())/wr.write_u8(convert::<W>(marker))/' \
       -e 's/write_marker(wr, Marker::Null).map_err(|e| e.0)/wr.write_u8(Marker::Null.to_u8())/' \
       -e '/fn write_marker<W:/i\#[inline(always)]' "$rmp/encode/mod.rs"
cat >>"$rmp/encode/mod.rs" <<'RS'

#[inline(never)]
fn convert<W>(m: Marker) -> u8 { m.to_u8() }
RS
cargo +1.95.0 build --lib --offline --locked --release -j1 --manifest-path "$d/harness/Cargo.toml" --target-dir "$d"
deps="$d/release/deps"
flags=(--edition=2021 -A unused -O -Coverflow-checks=yes -Ccodegen-units=2 -Cllvm-args=-threads=1
       -Clto=thin -L "dependency=$deps")
for dep in serde serde_json rmp chrono tikv_jemallocator rmp_serde; do
    lib=("$deps"/lib"$dep"-*.rlib)
    test "${#lib[@]}" = 1
    flags+=(--extern "$dep=${lib[0]}")
done

passes=-Cpasses=lower-constant-intrinsics,codegenprepare
for variant in base key plain plain-key marker literal; do
    out="$d/$variant"
    mkdir "$out"
    cp "$p/ust.rs" "$out"
    mode=base
    extra=("$passes")
    case "$variant" in
        key|plain-key) mode=key ;;
        marker) sed -i 's/serialize_field("f", \&self.f)/serialize_field("f", \&false)/' "$out/ust.rs" ;;
        literal) sed -i 's/serialize_field("r",/serialize_field("q",/' "$out/ust.rs" ;;
    esac
    if [[ $variant == plain* ]]; then extra=(); fi
    rustc +1.95.0 "${flags[@]}" "${extra[@]}" --cfg "$mode" -Csave-temps -Clinker=true \
          --out-dir "$out" "$out/ust.rs"
done
for mode in base key; do
    rustc +1.95.0 "${flags[@]}" "$passes" --cfg "$mode" --test "$p/ust.rs" -o "$d/test-$mode"
    "$d/test-$mode" --test-threads=1
done
