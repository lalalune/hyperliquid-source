# Run after the RE-006-twap-json-2d27b80 state builds.
set -eu
packet=$(dirname "$0")
source=work/i75pretty/state-first-Spot/harness
mkdir -p work/i75pretty/js
cp -R src/node-runtime/vendor/serde_json-1.0.154/. work/i75pretty/js/
sed -i '691s/inline/inline(always)/' work/i75pretty/js/src/ser.rs
for variant in lower middle; do
    d=work/i75pretty/spec-$variant
    mkdir -p "$d"
    cp -R "$source" "$d/"
    sed -i "s|../../../../src/node-runtime/vendor/serde_json-1.0.154|../../js|" "$d/harness/Cargo.toml"
    cat "$packet/spec.rs" >>"$d/harness/src/twap.rs"
    sed -i '/black_box(fields::number/i\    black_box(entry::<Map, Quantity> as *const ());\n    black_box(entry::<Map, Duration> as *const ());\n    black_box(entry::<Map, Option<std::num::NonZeroU64>> as *const ());\n    black_box(write_spec::<Spot, \&mut Vec<u8>, serde_json::ser::PrettyFormatter> as fn(\&_, \&mut _) -> _);' "$d/harness/src/main.rs"
    if test "$variant" = lower; then
        sed -i 's/fields.serialize_field("a",\&value.asset)/spec_field(\&mut fields,"a",\&value.asset)/' "$d/harness/src/twap.rs"
        sed -i '/black_box(fields::number/i\    black_box(entry::<Map, Asset> as *const ());' "$d/harness/src/main.rs"
    fi
    for side in a b; do
        target=work/i75/spec-$side
        RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --release --offline --locked -j 4 \
            --target-dir "$target" --bin named --manifest-path "$d/harness/Cargo.toml" -- -Cmetadata=spec"$variant"
        prefix=$(find "$target/release/deps" -name 'named-*' -samefile "$target/release/named")
        mkdir "$target/$variant"
        cp "$prefix".named.*.rcgu.o "$target/$variant/"
    done
done
