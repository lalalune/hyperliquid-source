#!/usr/bin/env bash
set -u
cd "$(git rev-parse --show-toplevel)"
P=research/work-items/RE-001-node115-gate-review-s4
run() { echo "\$ $*"; "$@"; echo "exit=$?"; echo; }
run git rev-parse HEAD
run sha256sum research/progress.json research/work-items/RE-001-node115-identity-readiness/readiness.json research/work-items/RE-001-node115-rule-h-cgu-copy-split/split.json research/work-items/RE-001-node115-placed-source-census/census.json
run python3 -B $P/review.py --out $P/review.json
run python3 -B $P/review.py --verify
run sha256sum $P/review.json
