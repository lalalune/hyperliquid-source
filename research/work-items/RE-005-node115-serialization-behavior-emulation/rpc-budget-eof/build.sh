set -eu
p=$(dirname "$0")
for n in a b; do
    d=work/i3907/budget-$n
    cargo build -q --offline --locked --release --manifest-path src/bincode-fork/Cargo.toml --target-dir "$d"
    rustc --edition 2024 -C panic=abort -O -L dependency="$d/release/deps" --extern bincode_fork="$d/release/libbincode_fork.rlib" "$p/probe.rs" -o "$d/probe"
done
cmp work/i3907/budget-{a,b}/probe
