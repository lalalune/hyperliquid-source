set -eu
p=$(dirname "$0")
for n in a b; do
    d=work/i3907/failure-$n
    for c in bincode-fork node115-client-blocks-error; do
        cargo build -q --lib --offline --locked --release --manifest-path "src/$c/Cargo.toml" --target-dir "$d"
    done
    rustc --edition 2024 -C panic=abort -O -L dependency="$d/release/deps" \
        --extern bincode_fork="$d/release/libbincode_fork.rlib" \
        --extern node115_client_blocks_error="$d/release/libnode115_client_blocks_error.rlib" \
        "$p/probe.rs" -o "$d/probe"
done
cmp work/i3907/failure-{a,b}/probe
