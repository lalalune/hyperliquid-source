#!/usr/bin/env bash
set -euo pipefail
out=$1
[[ $out =~ ^work/[A-Za-z0-9_-]+$ && ! -e $out ]]
base=research/work-items/RE-005-compact-operation-50c5a90
scratch=$(mktemp -d work/mode-XXXXXXXX)
cp "$base"/{fields,ids,vec}.rs "$scratch/"
cp "$(dirname "$0")/probe.rs" "$scratch/"
# Same locked graph and borrowed Vec writer. Specialize newtype variants too.
sed 's/CARGO_BUILD_JOBS=5/CARGO_BUILD_JOBS=3/' "$base/build.sh" >"$scratch/build.sh"
if [[ ${2:-} != control ]]; then
    sed -i "s/224b inline/224b inline' -e '232b inline/" "$scratch/build.sh"
fi
bash "$scratch/build.sh" "$out"
