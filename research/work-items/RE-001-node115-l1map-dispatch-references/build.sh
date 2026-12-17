#!/usr/bin/env bash
# The historical harness lock refers to an earlier node115-base dependency graph.
# Materialize those project files only under work/ and run the original #115 replay.
set -euo pipefail
out=${1:?pass a fresh directory under work/}
[[ $out == work/* && ! -e $out ]]
rev=fc3215bcfedfda7c47f5f13cbcd2aa7b71dafb5c
pkg=research/work-items/RE-001-node115-l1map-pairs
lock=research/work-items/RE-001-node115-lock-name
mkdir -p "$out/research/work-items"
mapfile -t dirs < <(python3 - "$lock/Cargo.lock" <<'PY'
import sys
import tomllib

for dep in tomllib.load(open(sys.argv[1], "rb"))["package"]:
    name = dep["name"]
    # node115-owned-cstring is inside node115-command-construction.
    if name.startswith("node115-") and name != "node115-owned-cstring":
        print("src/" + name)
PY
)
git archive "$rev" "$lock" "$pkg" research/work-items/RE-001-node115-l1map-entries "${dirs[@]}" |
    tar -xf - -C "$out"
cmp "$out/src/node115-base/src/l1_map.rs" "$pkg/inputs/l1_map.rs"
cmp "$out/$lock/Cargo.lock" "$lock/Cargo.lock"
cmp "$out/$pkg/rebuild.py" "$pkg/rebuild.py"
for path in tools artifacts provenance \
        research/work-items/RE-001-node115-reserve-growth \
        research/work-items/RE-001-node115-held-lifecycle \
        research/work-items/RE-001-node115-foundation-l1-map-byte-matches \
        research/work-items/RE-012-node115-wave20-fp-base-node-forks-census \
        research/work-items/RE-001-node115-first-party-wave5-consolidation; do
    ln -s "$PWD/$path" "$out/$path"
done
cd "$out"
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 PYTHONPATH=.:tools python3 -B "$pkg/rebuild.py" work/output
