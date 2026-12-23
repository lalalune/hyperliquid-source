set -eu
q=work/i91/payload
p=research/work-items/RE-002-node115-trading-state-encoders
mkdir -p "$q"
cp -R "$p/harness" "$q/"
sed -i 's|../../RE-|../../../../research/work-items/RE-|g' "$q/harness/Cargo.toml"
f=$q/harness/l/src/book.rs
sed -i '
 s/pub priority_rate: u32/pub priority_rate: Option<PriorityRate>/
 s/rename = "t", skip_serializing_if = "is_default")] pub tif: Option<Tif>/rename = "t")] pub tif: Option<Tif>/
 /pub struct OrderCore</,/^}/s/pub sz: M::Sz/pub sz: Option<M::Sz>/
 /pub struct BookOrder</,/^}/s/pub oid: Oid/pub oid: BookOid/
' "$f"
echo '#[derive(Ser, PartialEq)] pub struct BookOid(pub u64);' >> "$f"
for mode in wrapped scalar; do
  if [ "$mode" = scalar ]; then
    sed -i 's/pub oid: BookOid/pub oid: u64/; /pub struct BookOid(/d' "$f"
  fi
  for run in a b; do
    CARGO_TARGET_DIR="$PWD/$q/$run" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS='-C save-temps' \
      cargo +1.95.0 build --release --offline --locked -j 4 --target x86_64-unknown-linux-gnu \
        --manifest-path "$q/harness/Cargo.toml" -p trading_state_encoders --bin trading_state_encoders_one
    mkdir -p "$q/$run-$mode"
    cp "$q/$run/x86_64-unknown-linux-gnu/release/deps/"trading_state_encoders_one-*.trading_state_encoders_one.*.rcgu.o "$q/$run-$mode/"
  done
done
