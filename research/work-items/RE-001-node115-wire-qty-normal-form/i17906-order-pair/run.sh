set -eu
p=$(dirname "$0")
d="$1/debug/deps"
crate=node115_alt_trading_action_serialize
out="$1/libpair_order.rlib"
args=()
for dep in chrono const_hex serde serde_json; do
    files=("$d"/lib"$dep"-*.rlib)
    test "${#files[@]}" -eq 1
    args+=(--extern "$dep=${files[0]}")
done
rustc --edition 2021 --crate-type rlib --crate-name "$crate" \
    src/node115-alt-trading-action-serialize/src/lib.rs -L dependency="$d" \
    "${args[@]}" -o "$out"
rustc --edition 2021 "$p/pair.rs" -L dependency="$d" \
    --extern "$crate=$out" "${args[@]}" -o "$1/pair_fresh"
python3 -B "$p/check.py" "$1/pair_fresh"
