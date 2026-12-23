#!/usr/bin/env bash
# Run at repository root on the source revision recorded in README.md.
set -euo pipefail
p=$(dirname "$0")
w=work/i18076
mkdir -p "$w"
python3 -B "$p/controls.py" >"$w/control-full.log"
head -n "$(wc -l <"$p/lookup.log")" "$w/control-full.log" | cmp - "$p/lookup.log"
sed '1,/^{"local_misses":/d' "$w/control-full.log" >"$w/controls.log"
cmp "$p/controls.log" "$w/controls.log"
if [[ ${1:-} != --use-existing-build ]]; then
cargo build --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --target-dir "$w/build" -j 3
fi
d="$w/build/debug"
rustc --edition=2024 "$p/probe.rs" -L "$d/deps" --extern hl_node="$d/libhl_node.rlib" -o "$w/probe"
"$w/probe" >"$w/pairs.log"
runtime=$(echo "$d"/deps/libnode_runtime-*.rlib)
rustc --test --edition=2024 src/hl-node/tests/pending_run_values.rs -L "$d/deps" --extern hl_node="$d/libhl_node.rlib" --extern node_runtime="$runtime" -o "$w/pending"
"$w/pending" --test-threads=1 | sed '/^$/d' >"$w/pending.log"
cmp "$p/pairs.log" "$w/pairs.log"
