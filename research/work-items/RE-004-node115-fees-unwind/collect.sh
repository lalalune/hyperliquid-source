#!/usr/bin/env bash
# MIT. Third part of the fees unwind packet: packets whose builds call rustc directly (no top-level
# Cargo harness for unwind.py --build). Each build runs with collect_rustc/rustc first on PATH; the
# objects it wrote are fed to the ledger with unwind.py --objects. Run from the repository root.
# Order changes only the new_windows counts printed per step, not the per-window results.
set -u
P=research/work-items/RE-004-node115-fees-unwind
W=research/work-items
O=work/fees-unwind/objects
export PATH=$PWD/$P/collect_rustc:$PATH
run() {
    name=$1; shift; echo "== $name"; rm -rf "$O/$name"
    COLLECT=$PWD/$O/$name "$@" > "$O-$name.log" 2>&1
    echo "rc=$? objects=$(ls "$O/$name" 2>/dev/null | wc -l)"
}
feed() { python3 -B $P/unwind.py --objects "$1" "${2:-$O/$1}" | tail -n 1; }
mkdir -p $O
run compact-ref-l bash $W/RE-001-node115-compact-referrer-rows/build.sh i69left; feed compact-ref-l
run compact-ref-r bash $W/RE-001-node115-compact-referrer-rows/build.sh i69right; feed compact-ref-r
run fee-volume python3 -B $W/RE-001-node115-fee-volume-writers/census.py work/fee-volume-repro --build; feed fee-volume
run l1map python3 -B $W/RE-001-node115-l1map-account-clone/census.py; feed l1map
run vol-l bash $W/RE-001-node115-residual-user-volumes/build.sh work/volume-left; feed vol-l
run vol-r bash $W/RE-001-node115-residual-user-volumes/build.sh work/volume-right; feed vol-r
for p in bucket-pretty day-pretty pretty-rows referrer-row schedule-scan tracker-drop tracker-field user-row \
         user-pair user-outer user-collection user-insertion user-record user-sequence; do
    run $p bash $W/RE-004-fees-$p/build.sh; feed $p
done
run trial-rates bash $W/RE-004-fees-trial-rates/build.sh; feed trial-a work/trial-a
run referral-total python3 -B $W/RE-004-node115-referral-total/verify.py; feed referral-total
run stake-delta python3 -B $W/RE-004-node115-stake-delta/verify.py; feed stake-delta
run open-order-cap python3 -B $W/RE-004-node115-open-order-cap/verify.py; feed open-order-cap
export SAVE_TEMPS=1
run dobj2-top python3 -B $W/RE-004-node115-fees-data-objects/build_compare.py; feed dobj2-top
run dobj2-builders python3 -B $W/RE-004-node115-fees-data-objects/builders/build_compare.py; feed dobj2-builders
run dobj2-locations python3 -B $W/RE-004-node115-fees-data-objects/locations/build_compare.py; feed dobj2-locations
unset SAVE_TEMPS
bash $W/RE-004-fees-time-writers/build.sh > "$O-time-writers.log" 2>&1; echo "time-writers rc=$?"
feed time-writers-a work/fees-time/a/out
python3 -B $P/unwind.py --report > "$O-report.json"
