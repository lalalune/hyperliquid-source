#!/usr/bin/env bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
out=$(mktemp -d "$PWD/work/vacant.XXXXXXXX")
rustc +1.95.0 -Vv
for mode in first second wider next; do
    mkdir "$out/$mode"
    (
        cd "$out/$mode"
        cfg=()
        case "$mode" in first|second) ;; *) cfg=(--cfg "$mode") ;; esac
        rustc +1.95.0 --edition=2021 --crate-type=rlib -Copt-level=3 -Ccodegen-units=16 \
            -Crelocation-model=pie "${cfg[@]}" "$p/insert.rs"
        member=$(nm -A --defined-only libinsert.rlib 2>/dev/null | awk -F: '/ T install$/ {print $2}')
        ar p libinsert.rlib "$member" > insert.o
    )
done
python3 -B "$p/census.py" "$out" "$@"
