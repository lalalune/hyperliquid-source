#!/bin/bash
# Run at the repository root. Output and scratch source use work/<name>/.
set -euo pipefail
p=research/work-items/RE-008-alt-state-type-decoders
out=work/$1
mkdir "$out"
mkdir -p "$out/tree/harness"
cp -R "$p/harness/state" "$out/tree/harness/"
sed 's/-j2/-j4/' "$p/build.sh" >"$out/tree/build.sh"
if [[ ${2:-} != control ]]; then
    sed -i 's/walk_set::<User>/walk_set::<CValidator>/' "$out/tree/harness/state/l/src/lib.rs"
fi
bash "$out/tree/build.sh" state "$out/objects" --features full
