#!/bin/bash
# run.sh PREFIX DEPS: the match and two controls. DEPS is the dependency directory of RE-005-i3912-action-u8/build.sh.
# The build script is the one of RE-005-i3912-action-drop-units-2; `novote` drops the line that gives VoteGlobalAction's destructor a user.
set -euo pipefail
p=research/work-items/RE-005-i3912-action-drop-units-2
prefix=$1
deps=$2
line="    keep 'std::ptr::drop_in_place::<vote_global::VoteGlobalAction>'"
test "$(grep -cxF "$line" "$p/build.sh")" = 1
grep -vxF "$line" "$p/build.sh" > "${prefix}novote.sh"
options=(asset_set deploy::RegisterAssetRequest2)
bash "${prefix}novote.sh" "${prefix}inlined-7" "$deps" 7 "${options[@]}"
bash "${prefix}novote.sh" "${prefix}control-inlined-8" "$deps" 8 "${options[@]}"
bash "$p/build.sh" "${prefix}control-user-7" "$deps" 7 "${options[@]}"
