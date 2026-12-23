#!/bin/bash
# action-drop.sh OUT: configuration 7-PDR of RE-005-node115-action-drop-partitions (its README), for collect.py.
# Its objects give the compiled record of 0x26aede0, whose body the dcopy 0x277eab0 shares.
set -euo pipefail
out=${1:?build directory}
mkdir -p "$out"
bash research/work-items/RE-005-i3912-action-u8/build.sh "$out/act0" "$out/actdeps"
bash research/work-items/RE-005-node115-action-drop-partitions/build.sh "$out/adp7-PDR" "$out/actdeps" 7 PDR
