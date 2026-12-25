#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
work=${RESERVES_BUILD:-work/abci-reserves}
mkdir -p "$work"
work=$(realpath "$work")
rustc +1.95.0 -vV
python3 -c 'import capstone,sys; print("python",sys.version.split()[0],"capstone",capstone.__version__)'
RUSTFLAGS='-Coverflow-checks=yes -Csymbol-mangling-version=v0' cargo +1.95.0 build -j1 \
    --locked --offline --release --manifest-path \
    research/work-items/RE-002-node115-trading-state-encoders/harness/Cargo.toml \
    -p chrono -p rmp -p rmp-serde -p serde --target-dir "$work/rowlib"
RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' cargo +1.95.0 build -j1 \
    --locked --offline --release --manifest-path \
    research/work-items/RE-010-node115-l1-shared-hash-byte-matches/harness/Cargo.toml \
    -p tikv-jemallocator --target-dir "$work/jem"
python3 -B "$p/replay.py" "$work" "$@"
