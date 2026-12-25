set -euo pipefail
d=$(dirname "$0")
t=$(mktemp -d -p work)
rustc +1.95.0 -V
objdump --version | head -1
for i in 1 2; do
    rustc +1.95.0 --edition=2021 -O "$d/../settings-index-growth/index.rs" -o "$t/m$i"
    rustc +1.95.0 --edition=2021 -O "$d/../settings-write/write.rs" -o "$t/w$i"
done
cmp "$t/m1" "$t/m2"
cmp "$t/w1" "$t/w2"
sha256sum "$t/m1" | cut -d' ' -f1
elf=artifacts/node/115/hl-node
readelf -rW "$elf" | grep -E '^00000000064df(508|750) .*mem(cpy|set)@'
python3 -B "$d/reenter.py" "$t/m1" "$t/w1"
for bounds in 3c182b7:3c182fb 3c18353:3c18389 285cd0b:285cd32 285cfab:285d01d; do
    objdump -dMintel --start-address=0x${bounds%:*} --stop-address=0x${bounds#*:} "$elf" | sed 's/[[:space:]]*$//'
done
