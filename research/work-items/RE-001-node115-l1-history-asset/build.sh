#!/usr/bin/env bash
set -euo pipefail
h=research/work-items/RE-001-node115-foundation-seqmap-json-visitors/harness
out=work/l1-history-asset
mkdir -p "$out"
for run in first second; do
    root=$(mktemp -d "$out/$run.XXXXXX")
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 \
      RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
      cargo +1.95.0 rustc -j4 -p seqmap_json_visitors --bin seqmap_json_visitors \
        --manifest-path "$h/Cargo.toml" --offline --locked --release --target-dir "$root" -- -Clinker=true
    echo "$root" > "$out/$run.path"
done
