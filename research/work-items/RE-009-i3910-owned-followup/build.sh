#!/usr/bin/env bash
# Work from the repository root. Never execute any inspection binary.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export REPO=$PWD RUSTUP_TOOLCHAIN=1.95.0 CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
export PYTHONDONTWRITEBYTECODE=1 CARGO_INCREMENTAL=0
export PRIOR=$REPO/research/work-items/RE-009-i3910-owned-reference
unset OPEN_DEPS RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER JEMALLOC_OVERRIDE
sha256sum --check --quiet "$here/inputs.sha256"
out=${1:?choose a fresh directory under work}
mkdir "$out"
out=$(realpath "$out")
if [[ $# == 2 ]]; then
    # Optional reuse of the retained, matched dependency outputs from owned-reference.
    for name in deps core native repro; do
        test -d "$2/$name"
        ln -s "$(realpath "$2/$name")" "$out/$name"
    done
fi
cp "$here"/*.py "$here"/*.sh "$out/"
cd "$out"
export TMPDIR=$out
rustc +1.95.0 -vV
cargo +1.95.0 -V
python3 -B -c 'import sys,capstone,elftools; print(sys.version,capstone.__version__,elftools.__version__)'
if [[ $# == 1 ]]; then
    cp "$PRIOR/prepare.py" .
    bash "$PRIOR/deps.sh"
    bash "$PRIOR/core.sh"
fi
bash compile.sh chosen extalloc share
bash compile.sh together share
bash compile.sh hub extalloc hub
bash compile.sh metadata extalloc metadata
bash compile.sh graph extalloc graph path share
python3 -B "$PRIOR/review.py" open=chosen drop=chosen open=together open=hub open=metadata open=graph
python3 -B proof.py chosen
python3 -B pack.py
sha256sum records.json drops.json controls.json objects.json calls.json
