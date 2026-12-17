#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
w=$1
rustc +1.95.0 -Vv
for i in a b; do
    d="$w/$i"
    cargo +1.95.0 rustc --quiet --offline --locked --release --manifest-path src/node115-checkpoint-discovery/Cargo.toml --target-dir "$d" --lib -- -Coverflow-checks=yes --emit=obj -Ccodegen-units=1
    deps="$d/release/deps"
    rustc +1.95.0 --edition=2024 --crate-type=lib -O -Coverflow-checks=yes -Ccodegen-units=1 --emit=obj --extern node115_startup_admission="$(ls "$deps"/libnode115_startup_admission*.rlib)" "$q/probe.rs" -o "$d/probe.o"
done
python3 -B "$q/check.py" "$w"
for mode in '' --release; do
    cargo +1.95.0 test --quiet --offline --locked $mode --manifest-path src/node115-checkpoint-discovery/Cargo.toml --target-dir "$w/discovery" --test discovery
    cargo +1.95.0 test --quiet --offline --locked $mode --manifest-path src/node115-db/Cargo.toml --target-dir "$w" --test checkpoint_scan_layout --test checkpoint_maintenance --test checkpoint_allocation
done | sed -E 's/finished in [0-9.]+s/finished/' | sed '${/^$/d;}'
