set -eu
t=work/runtime
cargo build --locked --offline --manifest-path src/node-runtime/Cargo.toml --target-dir "$t"
deps="$t/debug/deps"
rustc -V
cargo -V
sha256sum src/{node-runtime,hl-node}/src/cli.rs src/node-runtime/Cargo.lock
sed '/^\/\/\/ Non-validator state at the first listener poll/,$d' src/hl-node/src/cli.rs > "$t/cli.rs"
echo 'pub mod cli;' > "$t/front.rs"
libs=(-L "$deps")
for dep in node_runtime global_constants node115_base node115_cli_validators node115_startup_output; do
    paths=("$deps"/lib"$dep"-*.rlib)
    test "${#paths[@]}" = 1
    libs+=(--extern "$dep=${paths[0]}")
done
rustc --edition=2024 --crate-type rlib --crate-name hl_node "$t/front.rs" "${libs[@]}" -o "$t/libhl_node.rlib"
for test in "$@"; do
    rustc --edition=2024 --test "src/hl-node/tests/$test.rs" "${libs[@]}" --extern hl_node="$t/libhl_node.rlib" -o "$t/$test"
    "$t/$test" --test-threads=1 --nocapture
done
