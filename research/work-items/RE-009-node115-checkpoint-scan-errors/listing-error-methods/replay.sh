#!/usr/bin/env bash
set -euo pipefail
q=research/work-items/RE-009-node115-checkpoint-scan-errors/diagnostic-construct
mkdir -p work
p=$(mktemp -d work/construct.XXXXXXXX)
cp "$q"/Cargo.lock "$q"/../paths.rs "$p"
sed 's|../../../src|../../src|;s|../RE-009|../../research/work-items/RE-009|' "$q/../Cargo.toml" > "$p/Cargo.toml"
sed 's|../../../src|../../src|' "$q/../scan.rs" > "$p/scan.rs"
rustc +1.95.0 -Vv
packet="$q/../listing-error-drop"
for n in a b; do
    CARGO_TARGET_DIR="$PWD/$p/$n" RUSTFLAGS='-C save-temps' cargo +1.95.0 build --lib --quiet --locked --offline --release --manifest-path "$p/Cargo.toml"
    d="$p/$n/release/deps"
    rustc +1.95.0 --edition=2024 -O -C overflow-checks=yes -C relocation-model=pie -C codegen-units=2 -C lto=thin -C save-temps --out-dir "$p/$n" -L "dependency=$d" --extern "anyhow=$(echo "$d"/libanyhow-*.rlib)" --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$packet/listing.rs"
done
python3 -B "$packet/check.py" "$p"/{a,b}
python3 -B "$packet/../listing-error-methods/compare.py" "$p"/{a,b}
