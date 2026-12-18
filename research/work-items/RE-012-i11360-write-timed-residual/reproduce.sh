#!/bin/bash
# Build each object twice, then require exact equality with the committed records.
set -euo pipefail
p=research/work-items/RE-012-i11360-write-timed-residual
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-3}
for r in a b; do
  CARGO_TARGET_DIR="work/residual-candidate-$r" RUSTFLAGS=-Csave-temps \
    cargo +1.95.0 rustc --release --offline --locked \
    --manifest-path "$p/Cargo.toml" -- -Ccodegen-units=1
  CARGO_TARGET_DIR="work/residual-timed-$r" \
    cargo +1.95.0 check --release --offline --locked \
    --manifest-path research/work-items/RE-012-node115-tcp-write-polls/timed/Cargo.toml \
    --target x86_64-unknown-linux-gnu
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$PWD/$p/link.sh" \
    CARGO_TARGET_DIR="work/residual-timed-$r" \
    cargo +1.95.0 build --release --offline --locked \
    --manifest-path research/work-items/RE-012-node115-tcp-write-polls/timed/Cargo.toml \
    --target x86_64-unknown-linux-gnu
done
python3 -B "$p/replay.py" \
  --candidate-build work/residual-candidate-a \
  --candidate-repeat-build work/residual-candidate-b \
  --matched-build work/residual-timed-a \
  --matched-repeat-build work/residual-timed-b
python3 -B -m unittest tests.test_transport_write_timed_residual_115 -v
