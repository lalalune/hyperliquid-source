set -eu
p=$(dirname "$0")
h=research/work-items/RE-015-node115-info-api-identity-batch-10/harness
d=work/request-owned
for label in first second plain; do
    out=$d/$label
    mkdir -p "$out"
    if [ "$label" = plain ]; then
        deps=$d/first/target/release/deps
        sed '/pub enum InfoRequest/,$ { /skip_serializing_if = "is_default"/d
        }; /only_use_db: bool/i\        #[serde(rename = "only_use_db")]' "$p/request.rs" > "$out/request.rs"
    else
        # Same lint cap as batch 10 for its locked vendored http crate.
        RUSTFLAGS=--cap-lints=allow cargo +1.95.0 build --offline --locked -j3 --release \
            --manifest-path "$h/Cargo.toml" --target-dir "$out/target" -p myinner --features serde_json/raw_value
        deps=$out/target/release/deps
        cp "$p/request.rs" "$out/request.rs"
    fi
    rustc +1.95.0 --edition=2024 --crate-name request --crate-type=cdylib -Copt-level=3 \
        -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -Clinker=true -Csave-temps \
        -Cllvm-args=-threads=3 --remap-path-prefix="$out=probe" "$out/request.rs" --out-dir "$out" \
        -L dependency="$deps" --extern serde="$(echo "$deps"/libserde-*.rlib)" \
        --extern serde_json="$(echo "$deps"/libserde_json-*.rlib)"
done
