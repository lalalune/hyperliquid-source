#!/usr/bin/env bash
set -euo pipefail
h=research/work-items/RE-001-node115-foundation-seqmap-json-visitors/harness
out=work/l1-capacity
mkdir -p "$out"
for run in first second; do
    root=$(mktemp -d "$out/$run.XXXXXX")
    cp -r "$h" "$root/harness"
    cp -r src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2 "$root/hashbrown"
    sed -i '/pub fn with_capacity_in(capacity: usize, alloc: A)/i\    #[inline(never)]' "$root/hashbrown/src/raw/mod.rs"
    cd "$root/harness"
    sed -i "s|../../../../src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2|../hashbrown|" Cargo.toml
    sed -i 's|../../RE-001-node115-alt-indexmap|../../../../research/work-items/RE-001-node115-alt-indexmap|;s|hold-reserve/vendor/indexmap-2.7.1|hold-release/vendor/indexmap-2.10.0|' Cargo.toml
    sed -i 's/=2.7.1/=2.10.0/' l/Cargo.toml
    cargo +1.95.0 update --offline -p indexmap --precise 2.10.0
    cd - >/dev/null
    diff -u "$h/Cargo.lock" "$root/harness/Cargo.lock" || test $? -eq 1
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 \
      RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
      cargo +1.95.0 rustc --config "profile.release.package.alt_state_decode.codegen-units=5" -j2 -p seqmap_json_visitors --bin seqmap_json_visitors \
        --manifest-path "$root/harness/Cargo.toml" --offline --locked --release --target-dir "$root" -- -Clinker=true
    echo "$root" > "$out/$run.path"
done
