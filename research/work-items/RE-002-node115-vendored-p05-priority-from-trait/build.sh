#!/bin/bash
# Offline ThinLTO build: RE-012-node115-priority-json-5260b00 build.sh unchanged, run from a copy of that packet
# (build.sh, priority.rs) whose priority.rs has probe.rs appended.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../..")
out=$(realpath -m "${1:?fresh output directory}")
[ ! -e "$out" ] || { echo "$out exists" >&2; exit 1; }
rustc +1.95.0 -Vv
mkdir -p "$out/recipe"
src=$root/research/work-items/RE-012-node115-priority-json-5260b00
cp "$src/build.sh" "$src/priority.rs" "$out/recipe/"
cat "$p/probe.rs" >> "$out/recipe/priority.rs"
cd "$root"
bash "$out/recipe/build.sh" "$out/b"
for f in "$out"/b/target/release/deps/*.o; do nm -S --defined-only "$f" 2>/dev/null; done | grep '10serde_json2de10from_trait' | cut -c18-
