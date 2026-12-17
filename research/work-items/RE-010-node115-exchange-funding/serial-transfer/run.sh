set -euo pipefail
d=$(dirname "$0")
w=work/i3919/serial-transfer
mkdir -p "$w"
t=artifacts/node/115/hl-node
src=src/node115-funding-settlement-user
rustc -V
python3 -V
objdump --version | head -1
sha256sum "$t" "$src"/{lib.rs,Cargo.lock} "$d"/{check.rs,trace.py,../settlement.py,../root-growth/growth.py} tools/{x86_115,bole_rate115}.py
readelf -wf "$t" | grep -E 'pc=000000000(2dc13a0|2bdf8f0|44770f0|3c6d940|3d9cb20|3ebf5a0|3914040|4205370)\.\.'
readelf -Wr "$t" | grep '^00000000064e78a8 '
for pair in 2bdfda9:2bdfdc7 2bdfe51:2bdfea4 4477134:4477176 3c6d96c:3c6d983 3d9cb75:3d9cbbe 3ebf5d9:3ebf61e 3914179:391419f 4205593:42055a7; do
    objdump -w -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$t" | sed -n '/^ /p' | sed 's/ *<.*//;s/[[:space:]]*$//'
done
python3 -B "$d/trace.py" | tee "$w/log"
grep '^[0-9]' "$w/log" > "$w/target"
test "$(wc -l < "$w/target")" = 290
for opt in 0 3; do
    rustc --edition 2021 --crate-type rlib --crate-name settlement -C opt-level=$opt "$src/lib.rs" -o "$w/libsettlement.rlib"
    rustc --edition 2021 -C opt-level=$opt --extern settlement="$w/libsettlement.rlib" "$d/check.rs" -o "$w/check"
    "$w/check" > "$w/rust$opt"
    cmp "$w/target" "$w/rust$opt"
done
sha256sum "$w"/{target,rust0,rust3}
