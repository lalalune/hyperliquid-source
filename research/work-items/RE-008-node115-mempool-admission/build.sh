#!/usr/bin/env bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
out=$(mktemp -d "$PWD/work/admission.XXXXXXXX")
rustc +1.95.0 -Vv
for mode in first second limit tag stride simple map; do
    mkdir "$out/$mode"
    (
        cd "$out/$mode"
        flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes)
        rustc +1.95.0 "${flags[@]}" --crate-type=rlib "$p/storage.rs"
        cfg=()
        case "$mode" in first|second) ;; *) cfg=(--cfg "$mode") ;; esac
        rustc +1.95.0 "${flags[@]}" --crate-type=lib --emit=obj -Ccodegen-units=1 \
            -Crelocation-model=pie --extern storage=libstorage.rlib "${cfg[@]}" "$p/admit.rs"
    )
done
python3 -B "$p/census.py" "$out" "$@"
