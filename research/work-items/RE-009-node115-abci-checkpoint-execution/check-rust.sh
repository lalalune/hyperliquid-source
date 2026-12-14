#!/usr/bin/env bash
# Re-run the selected local #115 reconstruction without starting a node.
set -euo pipefail
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
mkdir -p work/abci-identity
out=$(mktemp -d "$PWD/work/abci-identity/validation.XXXXXXXX")
export CARGO_TARGET_DIR="$out/check"
rustc -Vv
cargo -V
for profile in debug release; do
    flags=()
    if [ "$profile" = release ]; then flags+=(--release); fi
    for crate in abci abci-blake3 checkpoint-clock-text abci-checkpoint-replay-fixture \
        digest-reference-handoff digest-reference-handoff/quorum-line digest-support-gate \
        digest-vote-admission raw-history-retention
    do
        cargo test --offline --locked "${flags[@]}" --manifest-path "src/node115-$crate/Cargo.toml"
    done
done
for build in 1 2; do
    cargo build --release --offline --locked --manifest-path src/node115-abci/Cargo.toml \
        --target-dir "$out/$build"
done
sha256sum "$out"/{1,2}/release/libnode115_abci.rlib
cmp "$out"/{1,2}/release/libnode115_abci.rlib
cargo check --offline --locked --manifest-path src/hl-node/Cargo.toml
cargo clippy --offline --locked --no-deps --tests --manifest-path src/node115-abci/Cargo.toml -- -D warnings
