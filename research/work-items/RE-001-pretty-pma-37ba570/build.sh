#!/bin/bash
# Run at the repository root. Emit objects only.
set -euo pipefail
p=$(dirname "$0")
base=research/work-items/RE-001-node115-foundation-smallmap-content-wave5
json=src/node-runtime/vendor/serde_json-1.0.154
itoa=src/node115-risk-question-entry/vendor/itoa-1.0.11
out=work/${1:?fresh directory}
mkdir "$out"
rustc +1.95.0 -Vv
sha256sum "$base/Cargo.lock" "$base/Cargo.toml" "$json/src/ser.rs" "$itoa/src/lib.rs" \
    research/work-items/RE-001-node115-l1map-sampler/jem.rs
export CARGO_HOME="$PWD/$out/home" CARGO_TARGET_DIR="$PWD/$out/target"
cargo +1.95.0 build --offline --locked -j4 --release --manifest-path "$base/Cargo.toml" -p serde -p serde_json
d="$CARGO_TARGET_DIR/release/deps"
flags=(-Csymbol-mangling-version=v0 -Coverflow-checks=yes -Cembed-bitcode=yes -O)
rustc +1.95.0 --edition=2018 "${flags[@]}" --crate-type rlib --crate-name itoa --out-dir "$out" "$itoa/src/lib.rs"
flags+=(--edition=2021 -L dependency="$d")
cp -R "$json" "$out/json"
sed -i '1599s/inline/inline(never)/;619s/inline/inline(never)/' "$out/json/src/ser.rs"
for variant in control inline; do
    if [ "$variant" = inline ]; then
        sed -i '783i#[inline(always)]' "$out/json/src/ser.rs"
    fi
    rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type rlib --out-dir "$out" \
        --remap-path-prefix="$out/json=z_vendor/serde_json" \
        --extern serde_core="$(echo "$d"/libserde_core-*.rlib)" --extern itoa="$out/libitoa.rlib" \
        --extern memchr="$(echo "$d"/libmemchr-*.rlib)" --extern zmij="$(echo "$d"/libzmij-*.rlib)" \
        --cfg 'fast_arithmetic="64"' --cfg 'feature="raw_value"' --cfg 'feature="std"' \
        --cfg 'feature="unbounded_depth"' "$out/json/src/lib.rs"
    rustc +1.95.0 "${flags[@]}" -L dependency="$out" --extern serde="$(echo "$d"/libserde-*.rlib)" \
        --extern serde_json="$out/libserde_json.rlib" --emit=obj -Ccodegen-units=1 \
        -Cllvm-args=-inline-threshold=225 -o "$out/$variant.o" "$p/pma.rs"
done
