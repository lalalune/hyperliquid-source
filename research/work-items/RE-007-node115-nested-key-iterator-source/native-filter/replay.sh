set -eu
d=$(dirname "$0")
c=src/node115-oracle-nested-keys
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rustc -V
python3 -V
sha256sum "$c/src/lib.rs" "$c/src/native_filter.rs" "$d/probe.rs" tools/re007_oracle_sum_115.py
rustc --edition=2024 --crate-type=rlib --crate-name node115_oracle_nested_keys "$c/src/lib.rs" -O -o "$tmp/libkeys.rlib"
rustc --edition=2024 "$d/probe.rs" --extern node115_oracle_nested_keys="$tmp/libkeys.rlib" -O -o "$tmp/probe"
python3 "$d/check.py" "$tmp/probe"
