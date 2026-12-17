#!/usr/bin/env bash
set -u
cd "$(git rev-parse --show-toplevel)"
P=research/work-items/RE-001-node115-rule-h-cgu-copy-split
run() { echo "\$ $*"; "$@"; echo "exit=$?"; echo; }
run git rev-parse HEAD
run python3 -B $P/split.py --out $P/split.json
run sha256sum $P/split.json
run python3 -B $P/split.py --pairs
run python3 -B $P/spot.py $P/split.json 2
run python3 tools/byte_window_overlaps.py
