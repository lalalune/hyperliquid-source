#!/usr/bin/env bash
# From the checkout root. Build only the local probe with vendored crates.
set -euo pipefail
p=research/work-items/RE-001-node115-i3914-pair-a
w="$PWD/work/i3914-pair-a"
mkdir -p "$w"
export TMPDIR="$w" CARGO_HOME="$w/home" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export JEMALLOC_OVERRIDE=/usr/lib/libjemalloc.so
export PATH="$HOME/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH"
export PYTHONDONTWRITEBYTECODE=1
flags=(--locked --offline --release -j1 --manifest-path "$p/probe/Cargo.toml")
sha256sum artifacts/node/115/hl-node "$JEMALLOC_OVERRIDE" research/work-items/RE-005-node115-vault-address-derivation/corpus.tsv
rustc -vV
cargo --version
python3 -c 'import capstone,platform;print(platform.system(), platform.machine(), platform.python_version(), "capstone", capstone.__version__)'
for run in a b; do
    export CARGO_TARGET_DIR="$w/replay-$run"
    echo "Build $run"
    cargo rustc "${flags[@]}" -- -Csave-temps -Cllvm-args=--import-instr-limit=100
    python3 "$p/check.py" --objects "$CARGO_TARGET_DIR/release/deps"
done
cargo test "${flags[@]}" -- --nocapture
