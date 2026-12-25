#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
work=${FIELD_BUILD:-work/abci-optional-fields}
mkdir -p "$work"
work=$(realpath "$work")
cargo_build() {
    local packet=$1 out=$2
    shift 2
    cargo +1.95.0 build --offline --locked --release -j1 \
        --manifest-path "research/work-items/$packet/harness/Cargo.toml" \
        --target-dir "$work/$out" "$@"
}
rustc +1.95.0 -vV
python3 -c 'import capstone,sys; print("python",sys.version.split()[0],"capstone",capstone.__version__)'
export RUSTFLAGS='-Coverflow-checks=yes -Csymbol-mangling-version=v0'
cargo_build RE-001-node115-state-json-readers lib -p rmp -p rmp-serde -p serde_json -p serde
cargo_build RE-004-node115-wire-qty-decimal-string dec -p hl_wq115_l1
export RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0'
cargo_build RE-010-node115-l1-shared-hash-byte-matches jem -p tikv-jemallocator
python3 -B "$p/replay.py" "$work" "$@"
