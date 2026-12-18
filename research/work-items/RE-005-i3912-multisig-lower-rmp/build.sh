#!/bin/bash
set -euo pipefail
base=research/work-items/RE-005-i3912-multisig-owned-rmp/build.sh
grep -qx 'n=24' "$base"
sed 's/^n=24$/n=14/' "$base" | bash -se -- "$@"
