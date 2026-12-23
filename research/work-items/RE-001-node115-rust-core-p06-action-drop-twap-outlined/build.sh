#!/usr/bin/env bash
# Build the dependency directory with RE-005-i3912-action-u8/build.sh, then probe.sh (RE-005-i3912-action-drop/build.sh,
# mode full, plus one retained drop: drop_in_place::<types::TwapDetailsWire>) into OUT/act. Run from the repository root.
# The compared objects are OUT/act/*.node115_alt_trading_action_deserialize-*.rcgu.o.rcgu.o.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?new output directory}
mkdir "$out"
bash research/work-items/RE-005-i3912-action-u8/build.sh "$out/clean" "$out/deps"
bash "$here/probe.sh" "$out/act" "$out/deps" full
