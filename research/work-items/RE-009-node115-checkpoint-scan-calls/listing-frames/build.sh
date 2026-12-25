#!/usr/bin/env bash
set -euo pipefail
family=research/work-items/RE-009-node115-checkpoint-scan-calls
e=${family%calls}errors
p=${1:-$(mktemp -d work/listing3910.XXXXXXXX)}
echo "$p" >&2
if [[ ! -f "$p/Cargo.toml" ]]; then
    cp "$family/drop-frames/Cargo.lock" "$e/paths.rs" "$p"
    sed 's|../../../src|../../src|;s|../RE-009|../../research/work-items/RE-009|' "$e/Cargo.toml" > "$p/Cargo.toml"
    sed 's|../../../src|../../src|' "$e/scan.rs" > "$p/scan.rs"
fi
rustc +1.95.0 -Vv
for n in a b; do
    CARGO_TARGET_DIR="$PWD/$p/$n" RUSTFLAGS='-C save-temps' cargo +1.95.0 build --quiet -j6 --lib --offline --locked --release --manifest-path "$p/Cargo.toml"
    deps=$p/$n/release/deps
    mkdir -p "$p/$n/listing"
    rustc +1.95.0 --edition=2024 -O -C overflow-checks=yes -C relocation-model=pie \
      -C codegen-units=2 -C lto=thin -C save-temps --emit=obj --out-dir "$p/$n/listing" \
      -L "dependency=$deps" --extern "anyhow=$(echo "$deps"/libanyhow-*.rlib)" \
      --extern "tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib)" "$e/listing-error-drop/listing.rs"
done
python3 -B "$family/listing-frames/compare_listing.py" "$p"/{a,b}/listing
