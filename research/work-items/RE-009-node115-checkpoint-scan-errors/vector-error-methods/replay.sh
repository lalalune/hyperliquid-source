#!/usr/bin/env bash
set -euo pipefail
q=research/work-items/RE-009-node115-checkpoint-scan-errors/diagnostic-construct
mkdir -p work
p=$(mktemp -d work/construct.XXXXXXXX)
cp "$q"/Cargo.lock "$q"/../paths.rs "$p"
sed 's|../../../src|../../src|;s|../RE-009|../../research/work-items/RE-009|' "$q/../Cargo.toml" > "$p/Cargo.toml"
sed 's|../../../src|../../src|' "$q/../scan.rs" > "$p/scan.rs"
rustc +1.95.0 -Vv
for n in a b; do
    CARGO_TARGET_DIR="$PWD/$p/$n" RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --bin checkpoint-scan --quiet --locked --offline --release --manifest-path "$p/Cargo.toml" -- -C codegen-units=2
    CARGO_TARGET_DIR="$PWD/$p/default-$n" RUSTFLAGS='-C save-temps' cargo +1.95.0 build --quiet --locked --offline --release --manifest-path "$p/Cargo.toml"
done
python3 -B "$q/../vector-error-methods/check.py" "$p"/{a,b,default-a,default-b}/release/deps
