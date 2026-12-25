#!/usr/bin/env bash
# Linux x86-64 with installed rustc 1.95.0. Only synthetic Rust tests are executed.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
d=$(cd "$1" && pwd)
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
rustc +1.95.0 -vV
for x in a b; do
    bash research/work-items/RE-002-node115-elf-root-groups/build.sh "$d/$x"
    python3 -B "$p/compiler.py" "$d/$x" "$d/$x.json"
done
cmp "$d/a.json" "$d/b.json"
if test -e "$p/objects.json"; then cmp "$p/objects.json" "$d/a.json"; fi
sha256sum "$d"/{a,b}.json
for tag in large small; do
    "$d/a/$tag-test" --test-threads=1
done
