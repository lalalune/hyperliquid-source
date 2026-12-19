#!/bin/bash
set -euo pipefail
name=${1:?single path component}
[[ "$name" =~ ^[a-zA-Z0-9_-]+$ ]] && [[ "$name" != tracker3-control ]] || exit 2
out=work/$name
test ! -e "$out" && test ! -e "work/epoch4/$name" || exit 1
bash research/work-items/RE-001-node115-agent-map-default/build.sh "$name" >"$out-agent.log" 2>&1
bash research/work-items/RE-001-node115-staking-epoch-default/build.sh "$name" >"$out-staking.log" 2>&1
mkdir -p "$out/inputs/agent" "$out/inputs/staking"
ln -s "$PWD/$out/x86_64-unknown-linux-gnu" "$out/inputs/agent/x86_64-unknown-linux-gnu"
ln -s "$PWD/work/epoch4/$name/target" "$out/inputs/staking/x86_64-unknown-linux-gnu"
