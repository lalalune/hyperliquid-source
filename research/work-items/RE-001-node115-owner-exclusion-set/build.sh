#!/bin/bash
set -euo pipefail
packet=$(dirname "$0")
base=research/work-items/RE-001-round-22bc500
tmp=$(mktemp -d work/owner-exclusion-set.XXXXXXXX)
echo "$tmp"
if [ $# = 0 ]; then
    deps=$(bash research/work-items/RE-001-agent-expiry-3be8660/build.sh)
else
    deps=$1
fi
cp "$packet/probe.rs" "$tmp/"
sed 's/-Ccodegen-units=5/-Ccodegen-units=4/' "$base/build.sh" >"$tmp/build.sh"
bash "$tmp/build.sh" "$deps" >"$tmp/root"
