#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
src=src/node115-digest-reference-handoff
out=$(mktemp -d work/nested-020.XXXXXXXX)
trap 'rm -rf "$out"' EXIT
rustc +1.95.0 --version
rustc +1.95.0 --edition=2024 --crate-type=rlib --crate-name node115_digest_reference_handoff "$src/lib.rs" --out-dir "$out"
parent="node115_digest_reference_handoff=$out/libnode115_digest_reference_handoff.rlib"
rustc +1.95.0 --edition=2024 --crate-type=rlib --crate-name node115_quorum_line "$src/quorum-line/src/lib.rs" --extern "$parent" --out-dir "$out"
rustc +1.95.0 --edition=2024 "$p/probe.rs" --extern "$parent" --extern "node115_quorum_line=$out/libnode115_quorum_line.rlib" -o "$out/probe"
"$out/probe" > "$out/rows"
python3 -B "$p/verify.py" "$out/rows"
