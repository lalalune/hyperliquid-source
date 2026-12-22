#!/bin/bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
mkdir -p work
out=$(mktemp -d work/evm-a.XXXXXX)
cp "$p"/{allocator,probe}.rs "$out"
(
 cd "$out"
 rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin --crate-type staticlib probe.rs -o libprobe.a
 mapfile -t objs < <(ar t libprobe.a | grep '^libprobe\.probe\..*rcgu.o$')
 (("${#objs[@]}" > 0))
 ar x libprobe.a "${objs[@]}"
)
python3 -B "$p/check.py" "$out" | tee "$out/result.log"
cmp "$p/offline.log" "$out/result.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
