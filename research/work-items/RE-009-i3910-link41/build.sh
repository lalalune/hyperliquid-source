#!/usr/bin/env bash
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
out=${1:?fresh output directory}
mkdir "$out"
cp "$src/probe.rs" "$out/"
lib=$(rustc +1.95.0 --print target-libdir)
rustc +1.95.0 -Vv
(
    cd "$out"
    for name in core-120cbae4e86ec454.core.c1f1a4ba060b9bfa std-d1237ef7159db0a2.std.e28293b1aa0f68bd; do
        archive=lib${name%%.*}.rlib
        digest=$(sha256sum < "$lib/$archive")
        echo "$archive $digest"
        ar p "$lib/$archive" "$name-cgu.0.rcgu.o" > "${name%%-*}.o"
    done
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Ccodegen-units=1 -Clto=thin \
           -Coverflow-checks=yes -Csave-temps -o probe probe.rs
    nm -S probe.probe.*rcgu.o |grep -E 'is_contained|Display|pattern'
)
python3 -B "$src/capture.py" "$out" > "$out/probe.json"
sha256sum < "$out/probe.json"
