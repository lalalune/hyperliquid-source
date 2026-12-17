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
echo 'extern crate probe; fn main(){std::hint::black_box(probe::tail);}' > "$w/bin.rs"
opts=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0
    -L dependency="$d" --extern node115_checkpoint_discovery="$(ls "$d"/libnode115_checkpoint_discovery-*.rlib)"
    --extern tikv_jemallocator="$(ls "$d"/libtikv_jemallocator-*.rlib)" -Ccodegen-units=16)
for build in first second; do
    out="$w/$build"
    mkdir -p "$out"
    rustc +1.95.0 "${opts[@]}" -Adead_code --crate-type=rlib research/work-items/RE-009-node115-retention-row-count/skip-fold/probe.rs --out-dir "$out"
    rustc +1.95.0 "${opts[@]}" --extern probe="$out/libprobe.rlib" -Clto=thin -Cllvm-args=-import-instr-limit=70 --emit=link -Csave-temps "$w/bin.rs" --out-dir "$out"
done
python3 -B "$q/check.py" "$w" "${@:2}"
cargo +1.95.0 test --quiet --locked --offline --release --manifest-path src/node115-db/Cargo.toml --target-dir "$w/tests" --test checkpoint_large_sort --test checkpoint_large_maintenance --test checkpoint_maintenance -- --test-threads=1 | sed -E 's/finished in [0-9.]+s/finished/' | sed '${/^$/d;}'
cargo +1.95.0 test --quiet --locked --offline --manifest-path src/node115-db/Cargo.toml --target-dir "$w/tests" --test checkpoint_large_sort --test checkpoint_large_maintenance --test checkpoint_maintenance -- --test-threads=1 | sed -E 's/finished in [0-9.]+s/finished/' | sed '${/^$/d;}'
