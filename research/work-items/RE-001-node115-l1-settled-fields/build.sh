#!/usr/bin/env bash
set -euo pipefail
h=research/work-items/RE-001-node115-foundation-seqmap-json-visitors/harness
out=work/l1-settled-fields
mkdir -p "$out"
for run in first second; do
    root=$(mktemp -d "$out/$run.XXXXXX")
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 \
      RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
      cargo +1.95.0 rustc --config "profile.release.package.alt_state_decode.codegen-units=4" -j4 -p seqmap_json_visitors --bin seqmap_json_visitors \
        --manifest-path "$h/Cargo.toml" --offline --locked --release --target-dir "$root" -- -Clinker=true
    echo "$root" > "$out/$run.path"
done
h=research/work-items/RE-001-node115-foundation-seqmap-json-visitors/harness
out=work/l1-token-fields
mkdir -p "$out"
for run in first second; do
    root=$(mktemp -d "$out/$run.XXXXXX")
    cp -r "$h" "$root/harness"
    # The copy has the same depth as the original. Redirect the sibling vendor.
    sed -i 's|../../RE-001-node115-alt-indexmap|../../../../research/work-items/RE-001-node115-alt-indexmap|' "$root/harness/Cargo.toml"
    sed -i '/struct TokenSpec {/s/pub name: String,/pub name: trackers::TokenName,/' "$root/harness/l/src/records.rs"
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 \
      RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
      cargo +1.95.0 rustc --config "profile.release.package.alt_state_decode.codegen-units=2" -j4 -p seqmap_json_visitors --bin seqmap_json_visitors \
        --manifest-path "$root/harness/Cargo.toml" --offline --locked --release --target-dir "$root" -- -Clinker=true
    echo "$root" > "$out/$run.path"
done
h=research/work-items/RE-001-node115-foundation-seqmap-json-visitors/harness
out=work/l1-reference-configs
mkdir -p "$out"
for run in first second; do
    root=$(mktemp -d "$out/$run.XXXXXX")
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 \
      RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
      cargo +1.95.0 rustc --config "profile.release.package.alt_state_decode.codegen-units=9" -j2 -p seqmap_json_visitors --bin seqmap_json_visitors \
        --manifest-path "$h/Cargo.toml" --offline --locked --release --target-dir "$root" -- -Clinker=true
    echo "$root" > "$out/$run.path"
done
h=research/work-items/RE-001-node115-foundation-seqmap-json-visitors/harness
out=work/l1-reference-expected
mkdir -p "$out"
for run in first second; do
    root=$(mktemp -d "$out/$run.XXXXXX")
    cp -r "$h" "$root/harness"
    sed -i 's|../../RE-001-node115-alt-indexmap|../../../../research/work-items/RE-001-node115-alt-indexmap|' "$root/harness/Cargo.toml"
    sed -i '144s/"a map"/"a map or a sequence of tuples"/' "$root/harness/l/src/lib.rs"
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 \
      RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
      cargo +1.95.0 rustc --config "profile.release.package.alt_state_decode.codegen-units=9" -j2 -p seqmap_json_visitors --bin seqmap_json_visitors \
        --manifest-path "$root/harness/Cargo.toml" --offline --locked --release --target-dir "$root" -- -Clinker=true
    echo "$root" > "$out/$run.path"
done
