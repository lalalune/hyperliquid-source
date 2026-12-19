#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
d=${1:?fresh work directory}
[[ "$d" = work/* && ! -e "$d" ]]
mkdir -p "$d"
for mode in pair control; do
    rustc +1.95.0 --edition 2021 -O -C overflow-checks=yes --cfg "$mode" \
        --crate-type lib --emit=obj "$p/rows.rs" -o "$d/$mode.o"
done
(cd "$d" && sha256sum pair.o control.o)
