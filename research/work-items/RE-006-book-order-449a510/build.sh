set -eu
p=$(dirname "$0")
q=work/i148/order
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
cat "$p/order.rs" >>"$f"
sha256sum "$q/harness/Cargo.lock" "$f"
for run in a b; do
    export CARGO_TARGET_DIR="$PWD/$q/$run" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
    RUSTFLAGS='-C save-temps' RAYON_NUM_THREADS=4 cargo +1.95.0 rustc --release --offline --locked -j 4 \
        --target x86_64-unknown-linux-gnu --manifest-path "$q/harness/Cargo.toml" \
        -p trading_state_encoders --bin trading_state_encoders_one -- -Ccodegen-units=16
done
