#!/bin/bash
set -euo pipefail
h=research/work-items/RE-001-node115-foundation-seqmap-json-visitors/harness
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 \
 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
 cargo +1.95.0 rustc -j2 -p seqmap_json_visitors --bin seqmap_json_visitors \
 --manifest-path "$h/Cargo.toml" --offline --locked --release --target-dir work/v7 -- -Clinker=true
rustc +1.95.0 --edition=2021 --crate-type=rlib -C opt-level=3 -C overflow-checks=yes \
 --emit=obj src/node115-vaults-field-visitors/src/lib.rs -o work/v7/lib.o
