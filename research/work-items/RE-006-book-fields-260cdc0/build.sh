set -eu
p=$(dirname "$0")
q=work/i149/paired
base=research/work-items/RE-002-node115-trading-state-encoders/harness
mkdir -p "$q"
test ! -e "$q/harness"
cp -R "$base" "$q/"
sed -i 's|../../RE-|../../../../research/work-items/RE-|g' "$q/harness/Cargo.toml"
f=$q/harness/l/src/book.rs
sed -E -i '
 /pub struct OrderCore</,/^}/s/pub sz: M::Sz/pub sz: Option<M::Sz>/
 /pub struct BookOrder</,/^}/ {
    s/pub priority_rate: u32/pub priority_rate: Option<PriorityRate>/
    s/derive\(Ser, PartialEq\)/derive(PartialEq)/
    s/#\[serde\([^]]+\)\] //g
 }
' "$f"
sed -i '/pub enum Tif/d' "$f"
sed 's/s.serialize_field("t", \&self.tif)?/time_in_force(\&mut s, "t", self.tif)?/;s/s.serialize_field("o", \&id)/s.serialize_field("o", \&RestingId(id.0))/' \
    research/work-items/RE-006-book-order-449a510/order.rs >> "$f"
cat "$p/fields.rs" >> "$f"
bin=$q/harness/l/src/one.rs
sed -i '/^fn main()/,$d' "$bin"
cat "$p/probe.rs" >> "$bin"
cp -R src/node-runtime/vendor/serde_json-1.0.154 "$q/harness/json"
sed -i 's|../../../../src/node-runtime/vendor/serde_json-1.0.154|json|; /members =/a exclude = ["json"]' "$q/harness/Cargo.toml"
# Change only inlining hints in the private staging copy.
sed -i '
189s/inline/inline(always)/
213s/inline/inline(always)/
619s/inline/inline(never)/
1654s/inline/inline(never)/
2027s/inline/inline(always)/
2068s/^/#[inline(always)]/
2078s/^/#[inline(never)]/
' "$q/harness/json/src/ser.rs"
sha256sum "$q/harness/Cargo.lock" "$f" "$bin" "$q/harness/json/src/ser.rs"
for run in a b; do
    export CARGO_TARGET_DIR="$PWD/$q/$run" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
    RUSTFLAGS='-C save-temps' RAYON_NUM_THREADS=4 cargo +1.95.0 rustc --release --offline --locked -j 4 \
        --target x86_64-unknown-linux-gnu --manifest-path "$q/harness/Cargo.toml" \
        -p trading_state_encoders --bin trading_state_encoders_one -- -Ccodegen-units=1
done
