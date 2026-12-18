#!/bin/bash
set -eu
p=$(dirname "$0")
base=research/work-items/RE-006-node115-orderbook-twap-writers
for pass in first repeat; do
    d=$1/$pass
    mkdir -p "$d"
    cp -R "$base/harness" "$d/"
    h=$d/harness
    sed -i 's|../../RE-012-|../../../../research/work-items/RE-012-|g' "$h/Cargo.toml"
    cp "$p/empty.rs" "$h/src/main.rs"
    RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --release --offline --locked -j 4 \
        --target-dir "$d/target" --bin named --manifest-path "$h/Cargo.toml" -- \
        -Cmetadata=evmcollect16 -Ccodegen-units=16
done
