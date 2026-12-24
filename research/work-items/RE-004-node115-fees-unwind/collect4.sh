#!/usr/bin/env bash
# MIT. Fourth part of the fees unwind packet (2026-12-23): the windows registered after the third part.
# Harness windows: python3 -B $P/unwind.py --build --new. This script: the state sequence writers (their own
# build.sh with mode and unit count) and four packets that build with their own scripts. Each target directory is
# fed to the ledger with unwind.py --new --objects; the binding rule is unchanged. Run from the repository root.
# FEES_UNWIND_WORK (default work/fees-unwind) holds the ledger, W4 (default work/fees-unwind4) the build output.
set -u
P=research/work-items/RE-004-node115-fees-unwind
W=research/work-items
O=${W4:-work/fees-unwind4}
mkdir -p $O
feed() { python3 -B $P/unwind.py --new --objects "$1" "$2" | tail -n 1; }
for x in "state 6" "state 16" "exchange 6"; do
    set -- $x
    bash $W/RE-002-node115-state-sequence-writers/build.sh $O/ssw-$1-$2 $1 $2 > $O/ssw-$1-$2.log 2>&1
    echo "ssw $1 $2 rc=$?"; feed ssw-$1-$2 $O/ssw-$1-$2/objects
done
bash $W/RE-004-i3913-fees-row-prelink-inline/build.sh > $O/row-prelink.log 2>&1; echo "row-prelink rc=$?"
feed row-prelink work/fees-row-prelink
bash $W/RE-004-fees-tracker-readers/build.sh $O/tracker-readers > $O/tracker-readers.log 2>&1; echo "tracker-readers rc=$?"
feed tracker-readers $O/tracker-readers
bash $W/RE-004-fees-user-parent/build.sh > $O/user-parent.log 2>&1; echo "user-parent rc=$?"
feed user-parent work/fees-parent-inline/day
{ python3 -B $W/RE-009-i3923-abci-referral-sequence/rebuild.py $O/ref --fetch && python3 -B $W/RE-009-i3923-abci-referral-sequence/rebuild.py $O/ref; } > $O/ref.log 2>&1
echo "referral-sequence rc=$?"; feed referral-sequence $O/ref
for x in "fees-update-triplets triplets update" "fees-schedule-acceptance schedule schedule"; do
    set -- $x
    bash $W/RE-004-$1/build.sh $O/$2 > $O/$2.log 2>&1; echo "$2 rc=$?"
    feed $2-$3-a $O/$2/$3-a; feed $2-$3-b $O/$2/$3-b
done
bash $W/RE-004-node115-agy-fees-day-parent/build.sh > $O/day-parent.log 2>&1; echo "day-parent rc=$?"
for r in a b; do mkdir -p $O/dp-$r; cp work/agy-fees-day-parent/$r/out/*.o $O/dp-$r/; feed day-parent-$r $O/dp-$r; done
