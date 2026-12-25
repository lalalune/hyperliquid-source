#!/usr/bin/env bash
# Run from the repository root. Only execute the independently built probe.
set -eu
d=research/work-items/RE-010-i3912-voteexec-dispatch
mkdir -p work
scratch=$(mktemp -d "$PWD/work/voteexec-replay.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
uname -sm
rustc -Vv
cargo -V
python3 --version
if command -v gobjdump >/dev/null; then
    gobjdump --version | head -1
else
    objdump --version | head -1
fi
sha256sum artifacts/node/115/hl-node research/work-items/RE-005-node115-global-votes/records.tsv
rustfmt --edition 2021 --check "$d"/dispatch.rs "$d"/probe.rs
args=(--manifest-path "$d/Cargo.toml" --offline --locked -j1 --quiet)
export CARGO_INCREMENTAL=0
for build in first second; do
    export CARGO_TARGET_DIR="$scratch/$build"
    cargo build --release --bin voteexec-probe "${args[@]}"
    "$CARGO_TARGET_DIR/release/voteexec-probe" > "$CARGO_TARGET_DIR/probe.tsv"
    (cd "$CARGO_TARGET_DIR" && sha256sum release/voteexec-probe probe.tsv)
    cmp "$d/probe.tsv" "$CARGO_TARGET_DIR/probe.tsv"
done
cmp "$scratch/first/release/voteexec-probe" "$scratch/second/release/voteexec-probe"
echo "Two release executables byte identical. Both probe outputs match the archived TSV."
cargo test "${args[@]}"
cargo clippy "${args[@]}" --no-deps --all-targets -- -D warnings
python3 "$d/verify.py" --probe "$scratch/second/probe.tsv"
python3 tests/test_action_wire_voteexec_dispatch_115.py -v
