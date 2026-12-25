set -euo pipefail
w=work/i18076
d=$w/build/debug
args=(--edition=2024 -L dependency=$d/deps)
for crate in chrono net_utils global_constants node115_base node115_cli_validators node115_startup_output; do
    files=("$d"/deps/lib${crate}-*.rlib)
    test "${#files[@]}" = 1
    sha256sum "${files[0]}"
    args+=(--extern "$crate=${files[0]}")
done
sha256sum "$d/deps/libnode_runtime-644862e330cf65c0.rlib"
echo "pub extern crate node_runtime; #[path=\"$PWD/src/hl-node/src/cli.rs\"] pub mod cli;" | rustc "${args[@]}" --extern node_runtime="$d/deps/libnode_runtime-644862e330cf65c0.rlib" --crate-type lib --crate-name cli_test -o $w/libcli_test.rlib -
for name in local_run_option_values pending_run_values; do
    { if [[ $name == pending_run_values ]]; then echo "use hl_node::node_runtime;"; fi; cat src/hl-node/tests/$name.rs; } | rustc --edition=2024 -L dependency=$d/deps -L dependency=$d --extern hl_node=$w/libcli_test.rlib --test - -o "$w/$name"
    "$w/$name" --test-threads=1 | sed '/^$/d'
done
