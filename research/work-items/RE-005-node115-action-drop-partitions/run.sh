#!/bin/bash
# run.sh PREFIX DEPS: the six configurations and one control.
set -euo pipefail
p=$(dirname "$0")
for c in 7-PR 7-PDR 7-R 8-PR 8-PDR 6-R 8-; do bash "$p/build.sh" "$1$c" "$2" "${c%%-*}" "${c#*-}"; done
