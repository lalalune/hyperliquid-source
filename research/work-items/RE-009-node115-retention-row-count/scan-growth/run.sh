#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
w=$1
mkdir -p "$w"
base=research/work-items/RE-009-node115-checkpoint-scan-errors
cp "$base"/diagnostic-construct/Cargo.lock "$base"/paths.rs "$w"
sed 's|../../../src|../../src|;s|../RE-009|../../research/work-items/RE-009|' "$base/Cargo.toml" > "$w/Cargo.toml"
sed 's|../../../src|../../src|' "$base/scan.rs" > "$w/scan.rs"
cargo +1.95.0 build --quiet --offline --locked --release --lib --manifest-path "$w/Cargo.toml" --target-dir "$w/deps"
d=$w/deps/release/deps
rustc +1.95.0 -Vv
for build in first second; do
    out="$w/$build"
    mkdir -p "$out"
    rustc +1.95.0 --edition=2024 -Adead_code -O -Coverflow-checks=yes -Ccodegen-units=1 \
        -L dependency="$d" --extern node115_startup_admission="$(ls "$d"/libnode115_startup_admission*.rlib)" \
        --extern tikv_jemallocator="$(ls "$d"/libtikv_jemallocator*.rlib)" \
        -Clto=thin -Csave-temps "$q/main.rs" --out-dir "$out"
    fixture=$(mktemp -d "$out/fixture.XXXXXXXX")
    mkdir "$fixture/42"
    "$out/main" "$fixture"
done
python3 -B "$q/check.py" "$w" "${@:2}"
