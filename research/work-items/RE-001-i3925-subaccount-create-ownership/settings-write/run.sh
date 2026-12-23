set -euo pipefail
d=$(dirname "$0")
tmp=$(mktemp -d)
rustc +1.95.0 -V
objdump --version | head -1
for i in 1 2; do
    rustc +1.95.0 --edition=2021 -O "$d/write.rs" -o "$tmp/w$i"
done
cmp "$tmp/w1" "$tmp/w2"
python3 -B "$d/check.py" "$tmp/w1"
for pair in 285cc57:285ce26 285cf03:285d01d; do
    objdump -dMintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node | sed 's/[[:space:]]*$//'
done
