#!/usr/bin/env bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
out=$(mktemp -d "$PWD/work/rejected.XXXXXXXX")
rustc +1.95.0 -Vv
sha256sum "$p/../RE-008-node115-rpc-constructor/alloc.rs" "$p/drops.rs" | sed "s|$PWD/||"
for mode in first second single shift; do
    cfg=()
    case "$mode" in first|second) ;; *) cfg=(--cfg "$mode") ;; esac
    rustc +1.95.0 --edition=2021 --crate-type=lib -Copt-level=3 -Ccodegen-units=1 \
        -Crelocation-model=pie -Coverflow-checks=yes --emit=obj \
        "${cfg[@]}" -o "$out/$mode.o" "$p/drops.rs"
done
python3 -B "$p/census.py" "$out" "$@"
