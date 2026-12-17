set -euo pipefail
p=$(dirname "$0")
w=work/ex-user-lookup
mkdir -p "$w"
rustc -V
python3 -V
objdump --version | head -1
src=src/node115-funding-settlement-user
sha256sum "$src"/{lib.rs,Cargo.lock} "$p"/{compare.rs,probe.py} "$p"/../settlement.py
python3 -B "$p/probe.py" | tee "$w/probe"
grep '^[0-9]' "$w/probe" >"$w/target"
test "$(wc -l <"$w/target")" = 264
for opt in 0 3; do
    rustc --edition 2021 --crate-type rlib --crate-name settlement -C opt-level=$opt "$src/lib.rs" -o "$w/libsettlement.rlib"
    rustc --edition 2021 -C opt-level=$opt --extern settlement="$w/libsettlement.rlib" "$p/compare.rs" -o "$w/compare"
    "$w/compare" >"$w/rust$opt"
    cmp "$w/target" "$w/rust$opt"
done
sha256sum "$w"/{target,rust0,rust3}
for pair in 3914175:391419f 420551c:4205649 4205777:42057cf; do
    objdump -w -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
