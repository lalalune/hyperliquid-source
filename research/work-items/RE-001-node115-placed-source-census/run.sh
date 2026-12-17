#!/usr/bin/env bash
set -u
cd "$(git rev-parse --show-toplevel)"
P=research/work-items/RE-001-node115-placed-source-census
run() { echo "\$ $*"; "$@"; echo "exit=$?"; echo; }
run git rev-parse HEAD
run sha256sum research/catalogue/byte-coverage.json research/byte-windows.json
run python3 -B $P/census.py $P/census.json
run sha256sum $P/census.json
run python3 -B $P/summary.py
run python3 -B $P/delta.py
