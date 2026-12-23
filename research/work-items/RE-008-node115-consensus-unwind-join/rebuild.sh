#!/bin/sh
# Rebuild the crates of crates.txt into a fresh ledger (work/unwind-comparison, ignored by git) and print the rows of supplement.tsv.
set -e
cd "$(dirname "$0")/../../.."
python3 research/work-items/RE-002-node115-unwind-comparison/compare.py --build $(cat research/work-items/RE-008-node115-consensus-unwind-join/crates.txt) --jobs 3
python3 research/work-items/RE-008-node115-consensus-unwind-join/supplement.py
