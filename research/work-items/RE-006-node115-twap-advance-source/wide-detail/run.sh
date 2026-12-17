set -euo pipefail
d=$(dirname "$0")
w=$1
s=src/node115-twap-advance
bash "$d/../start-detail/run.sh" "$w"
diff -q "$d/../start-detail/detail.log" "$w/detail.log"
sha256sum src/node115-spot-scalar-conversions/src/{lib,indexed}.rs src/node115-u64-key-hash/lib.rs
rustc --edition 2024 -O --crate-type rlib --crate-name spot src/node115-spot-scalar-conversions/src/lib.rs -o "$w/libspot.rlib"
rustc --edition 2024 -O --extern spot="$w/libspot.rlib" "$d/rows.rs" -L dependency="$s/target/release/deps" --extern node115_twap_advance="$s/target/release/libnode115_twap_advance.rlib" -o "$w/wide"
python3 "$d/check.py" "$w" >"$w/wide.log"
tail -1 "$w/wide.log"
