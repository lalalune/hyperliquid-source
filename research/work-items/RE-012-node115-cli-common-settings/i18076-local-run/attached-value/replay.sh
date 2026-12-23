#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
w=work/i18076
d=$w/build/debug
args=(--edition=2024 -L "dependency=$d/deps" --extern hl_node="$d/libhl_node.rlib")
for name in local_run_option_values pending_run_values; do
    {
        if [[ $name == pending_run_values ]]; then echo "use hl_node::node_runtime;"; fi
        cat "src/hl-node/tests/$name.rs"
    } | rustc "${args[@]}" --test - -o "$w/$name"
    "$w/$name" --test-threads=1 | sed '/^$/d;s/; finished in .*$//'
done
rustc "${args[@]}" "$p/probe.rs" -o "$w/attached"
"$w/attached"
