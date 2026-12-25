#!/usr/bin/env bash
# The stage output is never executed. The test builds use the normal linker.
set -euo pipefail
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 RUSTUP_TOOLCHAIN=1.95.0
p=$(cd "$(dirname "$0")" && pwd)
out=$(cd "${1:?prepared work directory}" && pwd)
test -s "$out/rustc.argv"
test ! -e "$out/links.json"
mapfile -d '' -t args <"$out/rustc.argv"
variants=(TFG-kv TFG-vk TGF-kv TGF-vk FTG-kv FTG-vk FGT-kv FGT-vk GTF-kv GTF-vk GFT-kv GFT-vk)
for v in "${variants[@]}"; do
    dst="$out/fp-68-$v"
    mkdir "$dst"
    python3 -B "$p/experiment.py" "$out" "$v" link fp-68
    cp "$out/stage/probe" "$out/stage/probe.rs" "$out"/stage/probe.probe.*.rcgu.o "$dst/"
done
for v in TFG-kv TFG-vk; do
    dst="$out/fp-68-$v"
    rustc "${args[@]}" --test "$dst/probe.rs" -o "$dst/tests"
    echo "$v"
    "$dst/tests" --test-threads=1
done | tee "$out/tests.log"
python3 -B "$p/compare_links.py" "$out" >"$out/links.json"
