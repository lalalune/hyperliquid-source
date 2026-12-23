set -eu
p=$(dirname "$0")
q=work/i151/paired
h=$q/harness
items=research/work-items
mkdir -p "$q"
test ! -e "$h"
cp -R "$items/RE-002-node115-trading-state-encoders/harness" "$h"
cp -R src/node-runtime/vendor/serde_json-1.0.154 "$h/json"
cp -R "$items/RE-012-node115-tuple-line-writers/probe/itoa-1.0.11" "$h/itoa"
sed -i '
 /members =/a exclude = ["json","itoa"]
 s|../../RE-001-|../../../../research/work-items/RE-001-|
 s|../../RE-012-node115-tuple-line-writers/probe/itoa-1.0.11|itoa|
 s|../../../../src/node-runtime/vendor/serde_json-1.0.154|json|
' "$h/Cargo.toml"
sed -i '
 /pub enum Tif/d
 /pub struct OrderCore</,/^}/s/pub sz: M::Sz/pub sz: Option<M::Sz>/
 /pub struct BookOrder</,/^}/ {
    s/pub priority_rate: u32/pub priority_rate: Option<PriorityRate>/
    s/rename = "t", skip_serializing_if = "is_default"/rename = "t"/
 }
' "$h/l/src/book.rs"
cat "$items/RE-006-book-fields-260cdc0/fields.rs" "$p/pretty.rs" >> "$h/l/src/book.rs"
sed -i '/^fn main()/,$d' "$h/l/src/one.rs"
cat "$p/probe.rs" >> "$h/l/src/one.rs"
# Out-of-line fallible address encoder. The caller supplies a full buffer.
sed -i '
 /pub fn serialize_raw/i #[inline(never)]
 /serializer.serialize_str(to_hex_raw(text, bytes, false))/i\        if bytes.len() > text.len().saturating_sub(2) / 2 {\n            return Err(serde::ser::Error::custom("hex output too small"));\n        }
' "$h/l/src/hex.rs"
# Stage value helpers, key/value split and inlining boundaries in the private copy.
sed -i '
 189s/inline/inline(always)/
 213s/inline/inline(always)/
 224s/inline/inline(always)/
 232s/inline/inline(always)/
 619s/inline/inline(never)/
 645s/inline/inline(always)/
 661,664s/unreachable!()/invalid_map_state()/
 691s/inline/inline(always)/
 697s/ser::SerializeMap::serialize_entry(self, key, value)/{ ser::SerializeMap::serialize_key(self, key)?; ser::SerializeMap::serialize_value(self, value) }/
 717s/inline/inline(never)/
 1643s/inline/inline(always)/
 1654s/inline/inline(always)/
 1649,1660s/let s = buffer.format(value);/#[inline(never)] fn digits<W: ?Sized, I: itoa::Integer>(v: I, b: \&mut itoa::Buffer) -> \&str { b.format(v) } let s = digits::<W,_>(value, \&mut buffer);/
 2027s/inline/inline(always)/
 2068s/^/#[inline(always)]/
 2078s/^/#[inline(never)]/
' "$h/json/src/ser.rs"
cat "$p/values.rs" >> "$h/json/src/ser.rs"
sha256sum "$h/Cargo.lock" "$h/json/src/ser.rs" "$h/l/src/"{book,hex,one}.rs
for run in a b; do
    export CARGO_TARGET_DIR="$PWD/$q/$run" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
    RAYON_NUM_THREADS=4 RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --release -j 4 \
        --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$h/Cargo.toml" \
        -p trading_state_encoders --bin trading_state_encoders_one -- -Ccodegen-units=1
done
