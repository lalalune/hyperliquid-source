set -euo pipefail
p=$(dirname "$0")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cargo build --offline --locked --manifest-path src/node115-fees/Cargo.toml --target-dir "$tmp" -q
deps=$tmp/debug/deps
rustc --edition 2024 "$p/probe.rs" "$@" -L dependency="$deps" \
    --extern node115_fees="$tmp/debug/libnode115_fees.rlib" \
    --extern node115_assets="$(echo "$deps"/libnode115_assets-*.rlib)" -o "$tmp/probe"
python3 "$p/replay.py" | grep '^case ' | "$tmp/probe" | tee "$tmp/result"
test "$(grep -c ' PASS$' "$tmp/result")" = 14
