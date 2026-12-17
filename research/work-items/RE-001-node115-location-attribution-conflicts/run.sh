#!/usr/bin/env bash
set -u
cd "$(git rev-parse --show-toplevel)"
P=research/work-items/RE-001-node115-location-attribution-conflicts
run() { echo "\$ $*"; "$@"; echo "exit=$?"; echo; }
run git rev-parse HEAD
run sha256sum artifacts/node/115/hl-node research/work-items/RE-001-node115-fde-component-ownership/location-functions.tsv
run python3 -c "import capstone; print(capstone.__version__)"
run python3 -B $P/conflicts.py --out $P/conflicts.json
run python3 -B $P/conflicts.py --verify
run python3 -B $P/bincode.py
run sha256sum $P/conflicts.json
