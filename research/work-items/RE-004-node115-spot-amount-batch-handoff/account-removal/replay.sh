#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
src=src/node115-spot-scalar-conversions
t=artifacts/node/115/hl-node
sha256sum "$t" "$src"/{src/lib.rs,src/indexed.rs,Cargo.lock}
rustc -V
python3 -V
sha256sum src/node115-u64-key-hash/lib.rs
objdump -v | head -1
readelf -WS "$t" | grep -E '\.text |\.rodata '
readelf -wf "$t" |grep -E 'pc=0*(2d2d020|2d32af0|243f9d0|26e10e0|24cddc0|24c55a0|236de50)\.'
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for opt in 0 3; do
    echo opt=$opt
    rustc --edition 2024 --crate-type rlib --crate-name node115_spot_scalar_conversions -C opt-level=$opt "$src/src/lib.rs" -o "$tmp/libspot.rlib"
    rustc --edition 2024 -C opt-level=$opt --extern node115_spot_scalar_conversions="$tmp/libspot.rlib" "$here/check.rs" -o "$tmp/check"
    python3 -B "$here/verify.py" "$tmp/check"
done
cargo test --offline --locked --manifest-path "$src/Cargo.toml" 2>&1 | grep 'test result'
readelf -rW "$t" | grep '^0*64dfb50 '
for range in 2d32af0:2d32b4c 2d2d020:2d2d21f 2d2d610:2d2d629 2d2d6a9:2d2d6b4 2d2d743:2d2d879 243f9d0:243fb18 26e10e0:26e1134 24cddc0:24cdeb3; do
    objdump -w -Mintel -d --start-address=0x${range%:*} --stop-address=0x${range#*:} "$t" | sed 's/ <.*//'
done
for change in 's/tree.len() < 32/tree.len() <= 32/' 's/if removed.cleanup_account/if true/' ; do
    sed "$change" "$src/src/lib.rs" > "$tmp/lib.rs"
    sed "s@../../node115-u64-key-hash@$PWD/src/node115-u64-key-hash@" "$src/src/indexed.rs" > "$tmp/indexed.rs"
    rustc --edition 2024 --crate-type rlib --crate-name node115_spot_scalar_conversions "$tmp/lib.rs" -o "$tmp/libspot.rlib"
    rustc --edition 2024 --extern node115_spot_scalar_conversions="$tmp/libspot.rlib" "$here/check.rs" -o "$tmp/check"
    echo "$change"
    if python3 -B "$here/verify.py" "$tmp/check" > "$tmp/out" 2>&1; then exit 1; fi
    grep '^mismatch byte' "$tmp/out"
done
