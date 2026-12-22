#!/usr/bin/env bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
out=$(mktemp -d "$PWD/work/policy.XXXXXXXX")
rustc +1.95.0 -Vv
sha256sum src/node115-base/src/l1_map.rs "$p/probe.rs" | sed "s|$PWD/||"
for mode in first second inclusive always_collect invert; do
    mkdir "$out/$mode"
    cfg=()
    case "$mode" in first|second) ;; *) cfg=(--cfg "$mode") ;; esac
    rustc +1.95.0 --edition=2024 --crate-type=lib -Copt-level=3 -Ccodegen-units=16 \
        -Crelocation-model=pie -Coverflow-checks=yes -Adead_code --emit=obj \
        "${cfg[@]}" --out-dir "$out/$mode" "$p/probe.rs"
done
python3 -B "$p/census.py" "$out" "$@"
