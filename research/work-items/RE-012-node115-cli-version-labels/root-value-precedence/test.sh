set -eu
t=work/runtime
cargo build --locked --offline --manifest-path src/node-runtime/Cargo.toml --target-dir "$t"
rustc -V
cargo -V
sha256sum src/{hl-node,node-runtime}/src/cli.rs src/node-runtime/Cargo.lock src/hl-node/tests/pending_root.rs
sed '/^\/\/\/ Non-validator state at the first listener poll/,$d' src/hl-node/src/cli.rs >"$t/cli.rs"
printf 'pub mod cli;\npub use node_runtime;\n' >"$t/front.rs"
libs=(-L "$t/debug/deps")
for dep in node_runtime global_constants node115_base node115_cli_validators node115_startup_output; do
    paths=("$t"/debug/deps/lib"$dep"-*.rlib)
    test "${#paths[@]}" = 1
    libs+=(--extern "$dep=${paths[0]}")
done
rustc --edition=2024 --crate-type rlib --crate-name hl_node "$t/front.rs" "${libs[@]}" -o "$t/libhl_node.rlib"
: >"$t/root_cases.rs"
for name in pending_root root_chain root_chain_scope top_level_key pending_short short_display; do
    printf '#[path="../../src/hl-node/tests/%s.rs"] mod %s;\n' "$name" "$name" >>"$t/root_cases.rs"
done
rustc --edition=2024 --test "$t/root_cases.rs" "${libs[@]}" --extern hl_node="$t/libhl_node.rlib" -o "$t/root_cases"
"$t/root_cases" --test-threads=1 --nocapture
