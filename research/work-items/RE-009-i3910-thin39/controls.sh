#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-i3910-thin39
mkdir -p "$1"
for profile in one two four noargs reduced; do
    bash "$p/build.sh" "$1/$profile" "$profile" >"$1/$profile.log"
done
