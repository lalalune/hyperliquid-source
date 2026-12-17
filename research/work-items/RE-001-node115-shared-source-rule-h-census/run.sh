#!/usr/bin/env bash
set -u
cd "$(git rev-parse --show-toplevel)"
P=research/work-items/RE-001-node115-shared-source-rule-h-census
run() { echo "\$ $*"; "$@"; echo "exit=$?"; echo; }
run git rev-parse HEAD
run python3 -B $P/census.py --out $P/census.json
run sha256sum $P/census.json
run python3 -B $P/breakdown.py
run python3 -B $P/spot.py
run python3 tools/byte_window_overlaps.py
