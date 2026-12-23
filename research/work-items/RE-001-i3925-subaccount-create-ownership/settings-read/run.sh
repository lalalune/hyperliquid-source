set -euo pipefail
d=$(dirname "$0")
tmp=$(mktemp -d)
rustc +1.95.0 -V
objdump --version | head -1
for i in 1 2; do
    rustc +1.95.0 --edition=2021 -O --crate-type lib --emit=obj "$d/lookup.rs" -o "$tmp/l$i.o"
    rustc +1.95.0 --edition=2021 -O "$d/driver.rs" -o "$tmp/d$i"
done
cmp "$tmp/l1.o" "$tmp/l2.o"
cmp "$tmp/d1" "$tmp/d2"
objcopy -O binary -j .text.settings "$tmp/l1.o" "$tmp/body"
objcopy -O binary -j .rodata.cst16 "$tmp/l1.o" "$tmp/data"
(cd "$tmp"; nm -S l1.o) | sed 's/[[:space:]]*$//'
python3 -B "$d/check.py" "$tmp"
(cd "$tmp"; objdump -drMintel l1.o) | sed 's/[[:space:]]*$//'
objdump -dMintel --start-address=0x3c18260 --stop-address=0x3c18389 artifacts/node/115/hl-node | sed 's/[[:space:]]*$//'
