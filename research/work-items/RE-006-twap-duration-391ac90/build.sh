# Run at the repository root with bash. Use fresh output directories.
set -eu
d=work/i75/model
base=research/work-items/RE-006-node115-orderbook-twap-writers
wave=research/work-items/RE-006-node115-orderbook-fde-wave4
mkdir -p "$d"
cp -r "$base/harness" "$d/"
cp -r src/node-runtime/vendor/rmp-serde-1.3.0 "$d/rmps"
sed -i '/fn serialize_f64(self, v: f64)/i\    #[inline(never)]' "$d/rmps/src/encode.rs"
sed -i 's|../../../../src/node-runtime/vendor/rmp-serde-1.3.0|../rmps|;s|../../RE-012|../../../../research/work-items/RE-012|' "$d/harness/Cargo.toml"
for side in a b; do
    export CARGO_TARGET_DIR="$PWD/work/i75/fresh-$side"
    mkdir "$CARGO_TARGET_DIR"
    deps="$CARGO_TARGET_DIR/release/deps"
    for variant in base outlined; do
        source=$base
        if [ "$variant" = outlined ]; then source=$d; fi
        RUSTFLAGS="-C save-temps" cargo +1.95.0 rustc --bin named --release --offline --locked -j 5 \
            --manifest-path "$source/harness/Cargo.toml" -- -Ccodegen-units=32
        prefix=$(find "$deps" -name 'named-*' -samefile "$CARGO_TARGET_DIR/release/named")
        mkdir "$CARGO_TARGET_DIR/$variant"
        cp "$prefix".named.*.rcgu.o "$CARGO_TARGET_DIR/$variant/"
    done
    RUSTFLAGS="-C save-temps -C codegen-units=16" cargo +1.95.0 build --release --offline --locked -j 5 \
        --manifest-path "$wave/harness/Cargo.toml"
    prefix=$(find "$deps" -name 'orderbook_rmp_wave4-*' -samefile "$CARGO_TARGET_DIR/release/orderbook_rmp_wave4")
    mkdir "$CARGO_TARGET_DIR/wave"
    cp "$prefix".orderbook_rmp_wave4.*.rcgu.o "$CARGO_TARGET_DIR/wave/"
done
