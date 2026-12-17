set -eu
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
cargo +1.95.0 build --offline --locked --quiet --manifest-path src/node115-checkpoint-discovery/Cargo.toml --target-dir "$w"
rustc +1.95.0 --edition=2024 "$(dirname "$0")/race.rs" -L dependency="$w/debug/deps" --extern node115_checkpoint_discovery="$w/debug/libnode115_checkpoint_discovery.rlib" -o "$w/race"
cd "$w"
mkdir -p checkpoint/7
touch checkpoint/7/CHECKPOINT_COMPLETE
strace -V | head -1
trace() {
    strace -qq -e trace=statx -o raw "$@" ./race
    grep checkpoint raw | sed -E 's/\{stx_mask=.*\}/<metadata>/;s/0x[0-9a-f]+/<out>/'
}
trace
marker=$(grep -n '7/CHECKPOINT_COMPLETE"' raw | head -1 | cut -d: -f1)
outer=$(grep -n '"checkpoint"' raw | head -1 | cut -d: -f1)
for n in "$marker" "$((marker+1))" "$outer" "$((outer+1))"; do
    echo "ENOENT statx $n"
    trace -e inject=statx:error=ENOENT:when=$n
done
touch checkpoint/7/CHECKPOINT_COMPLETE_EVMSTATE
trace -e inject=statx:error=ENOENT:when=$((marker+1))
