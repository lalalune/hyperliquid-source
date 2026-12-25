#!/usr/bin/env bash
# Rebuild the rejection-task and rejection-poll probes against this commit's src/, with one variant of
# src/net-utils/src/lz4.rs, and run both packets' own rebuild.py checks. Nothing captured is run.
# Usage, from the repository root: check.sh MODE OUT     MODE = main | lz4-before | no-inline
set -uo pipefail
mode=${1:?mode}; out=$(realpath -m "${2:?out}")
packet=research/work-items/RE-012-node115-node-runtime-rejection-reproduction
tree=$out/tree-$mode
rm -rf "$tree"; mkdir -p "$tree"
git archive HEAD src research/work-items/RE-012-node115-node-runtime-rejection-task research/work-items/RE-012-node115-node-runtime-rejection-poll | tar -x -C "$tree"
python3 $packet/variant.py "$mode" "$tree/src/net-utils/src/lz4.rs" || exit 2
sha256sum "$tree/src/net-utils/src/lz4.rs" | cut -c1-16
for name in rejection-task rejection-poll; do
    if ! bash "$tree/research/work-items/RE-012-node115-node-runtime-$name/build.sh" "$out/$mode-$name" > "$out/$mode-$name.build.log" 2>&1; then
        echo "$name build failed"; continue
    fi
    echo "$name: $(cd research/work-items/RE-012-node115-node-runtime-$name && python3 rebuild.py --objects "$out/$mode-$name" --check 2>&1 | tail -1)"
done
