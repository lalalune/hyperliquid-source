set -euo pipefail
d=$(dirname "$0")
w=work/i3919/right-wake
mkdir -p "$w"
t=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $t" | sha256sum -c -
rustc -Vv
python3 -V
objdump --version | head -1
sha256sum "$t" "$d"/{model.rs,wake.py,../right-handoff/right.py,../queue-order/order.py,../local-join/join.py,../serial-transfer/trace.py,../settlement.py,../root-growth/growth.py} tools/{x86_115,bole_rate115}.py
readelf -wf "$t" | grep -E 'pc=000000000(371d950|5bc0de0|3b8b8c0)\.\.'
readelf -rW "$t" | grep -E '^000000000(64dfe90|64e06b8|64df620) '
for pair in 3b8b8dc:3b8b90e 371da44:371daad 5bc0de0:5bc0ea5 5bc0f2d:5bc0f40; do
    objdump -w -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$t" | sed -n '/^ /p' | sed 's/ *<.*//;s/[[:space:]]*$//'
done
python3 -B "$d/wake.py" | tee "$w/log"
grep '^[0-9]' "$w/log" > "$w/target"
test "$(wc -l < "$w/target")" = 50
for opt in 0 3; do
    rustc --edition=2021 -Copt-level=$opt -Coverflow-checks=yes "$d/model.rs" -o "$w/check"
    sed "s/ :.*//" "$w/target" | "$w/check" >"$w/rust$opt"
    cmp "$w/target" "$w/rust$opt"
done
sha256sum "$w"/{target,rust0,rust3}
