set -euo pipefail
d=$(dirname "$0")
t=$(mktemp -d -p work)
rustc +1.95.0 -V
objdump --version | head -1
for i in 1 2; do
    rustc +1.95.0 --edition=2021 -O "$d/model.rs" -o "$t/m$i"
done
cmp "$t/m1" "$t/m2"
sha256sum "$t/m1" | cut -d' ' -f1
elf=artifacts/node/115/hl-node
readelf -rW "$elf" | grep '00000000064df508 .*memcpy@GLIBC_2.14'
python3 -B "$d/check.py" "$t/m1"
for bounds in 285cf1c:285d01d 26f6360:26f67f0; do
    objdump -dMintel --start-address=0x${bounds%:*} --stop-address=0x${bounds#*:} "$elf" | sed 's/[[:space:]]*$//'
done
