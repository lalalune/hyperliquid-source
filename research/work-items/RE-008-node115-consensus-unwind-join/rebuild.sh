#!/bin/sh
# Rebuild the crates of crates.txt into a fresh ledger (work/unwind-comparison, ignored by git) and print the rows of supplement.tsv.
set -e
cd "$(dirname "$0")/../../.."
python3 research/work-items/RE-002-node115-unwind-comparison/compare.py --build $(cat research/work-items/RE-008-node115-consensus-unwind-join/crates.txt) --jobs 3
# Probe packets with their own build.sh (rustc -Csave-temps into work/<name>.*); their objects go in with --objects.
for p in error-debug:error-debug consensus-error-ref-debug:error-ref-debug certificate-signers:cert-signers; do
    n=${p%%:*}; w=${p##*:}
    bash research/work-items/RE-008-node115-$n/build.sh || echo "build.sh of $n exited $?"
    python3 research/work-items/RE-002-node115-unwind-comparison/compare.py --objects research/work-items/RE-008-node115-$n "$(ls -dt work/$w.* | head -1)"
done
# Packets whose build.sh takes an output folder as its first argument.
out=work/unwind-join-builds
for n in RE-008-i3926-quorum-count-595bc40 RE-008-i3926-stake-members-595c270 RE-008-i3926-heartbeat-init-5a71aa0 RE-008-i3926-heartbeat-pair-5a71d90 RE-008-i3926-heartbeat-setup-5a71ee0 RE-008-i3926-heartbeat-joint-5a327a0; do
    rm -rf "$out/$n"; mkdir -p "$out"
    bash research/work-items/$n/build.sh "$PWD/$out/$n"
    python3 research/work-items/RE-002-node115-unwind-comparison/compare.py --objects research/work-items/$n "$out/$n"
done
python3 research/work-items/RE-008-node115-consensus-unwind-join/supplement.py
