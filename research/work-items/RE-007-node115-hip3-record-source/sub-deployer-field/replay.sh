#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-hip3-disabled-record
w=work/i3920/field
mkdir -p "$w"
rustc -Vv
python3 -V
for dir in a b; do
    cargo build --offline --release --locked --manifest-path "$s/Cargo.toml" --target-dir "$w/$dir"
    sha256sum "$w/$dir/release/libnode115_hip3_disabled_record.rlib"
done
cmp "$w"/{a,b}/release/libnode115_hip3_disabled_record.rlib
rustc --edition 2024 -O "$p/probe.rs" -L dependency="$w/a/release/deps" --extern node115_hip3_disabled_record="$w/a/release/libnode115_hip3_disabled_record.rlib" -o "$w/probe"
rustc -O --edition=2024 --crate-type lib --emit=obj "$p/iterator.rs" -o "$w/outer.o"
objdump -dr -Mintel "$w/outer.o"
objcopy -O binary --only-section=".text.*" --wildcard "$w/outer.o" "$w/outer.raw"
python3 -B "$p/check.py" "$w/probe" "$w/outer.raw"
cargo test --release --offline --locked --manifest-path "$s/Cargo.toml" --target-dir "$w/a"
cargo clippy --offline --locked --all-targets --manifest-path "$s/Cargo.toml" --target-dir "$w/a" -- -D warnings
cargo fmt --manifest-path "$s/Cargo.toml" -- --check
