#!/usr/bin/env bash
set -euo pipefail
base=research/work-items/RE-001-node115-foundation-seqmap-json-visitors/harness
out=work/l1-vault-twin
mkdir -p "$out"
for run in first second; do
    root=$(mktemp -d "$out/$run.XXXXXX")
    h="$root/harness"
    cp -r "$base" "$h"
    sed -i 's@../../RE-001-@../../../../research/work-items/RE-001-@' "$h/Cargo.toml"
    sed -i '/default = "default_lockup"/d' "$h/l/src/trackers.rs"
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 \
      RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
      cargo +1.95.0 rustc -j5 -p seqmap_json_visitors --bin seqmap_json_visitors \
        --manifest-path "$h/Cargo.toml" --offline --locked --release --target-dir "$root/out" -- -Clinker=true
    echo "$root/out" > "$out/$run.path"
done
