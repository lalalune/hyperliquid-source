#!/bin/bash
# Recompute the committed target vectors of the fees behavior packets with the packets' own interpreters (the node is only read).
set -u
cd "$(git rev-parse --show-toplevel)"
for d in RE-004-i3913-quote-residual-paths RE-004-node115-fee-tier-selection-115 RE-004-node115-fee-tier-selection-115/worker-maker-boundaries RE-004-node115-fee-tier-selection-115/refresh-clock RE-004-node115-fee-tier-selection-115/mode2-perps RE-004-node115-volume-maker-lane-115 RE-004-i3913-per-user-fee-rate-triplets-emulation-115 \
  RE-004-i3913-perp-fill-trial-ledger RE-004-i3913-volume-writer-scale-table RE-004-i3913-volume-writer-window-shapes RE-004-i3913-register-referrer-emulation RE-004-i3913-selection-trial-records \
  RE-004-i3913-reward-claim-emulation RE-004-node115-fee-trial-gate-115 RE-004-i3913-spot-fee-breakdown-emulation-115 RE-004-i3913-spot-fill-writer RE-004-node115-daily-settlement-115; do
  p=research/work-items/$d; [ -f $p/verify.py ] || { echo "$d: no verify.py"; continue; }
  s=$(date +%s); timeout 1500 python3 -B $p/verify.py >work/r/v.log 2>&1; c=$?
  echo "$d exit $c $(( $(date +%s)-s ))s | $(tail -c 300 work/r/v.log | tr '\n' ' ')"
  git diff --quiet -- $p || { echo "  FILES CHANGED"; git diff --stat -- $p | tail -3; }
done
echo end
