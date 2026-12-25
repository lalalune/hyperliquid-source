set -euo pipefail
d=$(dirname "$0")
t=$(mktemp -d -p work)
rustc +1.95.0 -V
objdump --version | head -1
for i in 1 2; do
    rustc +1.95.0 --edition=2021 -O "$d/index.rs" -o "$t/m$i"
done
cmp "$t/m1" "$t/m2"
sha256sum "$t/m1" | cut -d' ' -f1
elf=artifacts/node/115/hl-node
readelf -rW "$elf" | grep -E '^00000000064df(508|750) .*mem(cpy|set)@'
python3 -B "$d/check.py" "$t/m1"
for bounds in 26f649b:26f64e6 3ed89a0:3ed8a50 3ed8da0:3ed9001 3ddd030:3ddd09e; do
    objdump -dMintel --start-address=0x${bounds%:*} --stop-address=0x${bounds#*:} "$elf" | sed 's/[[:space:]]*$//'
done
