#!/bin/bash
set -eu
p=research/work-items/RE-007-node115-risk-deficit-consume
sym=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["units32"]["consume"]["symbol"])' "$p/single-build/result.json")
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for dir in "$@"; do
    cargo +1.95.0 rustc --offline --locked --release --bin recon \
        --manifest-path src/node115-risk-deficit-consume/Cargo.toml \
        --target-dir "$dir" -- -C codegen-units=32 -C link-arg=-Wl,-u,"$sym"
done
