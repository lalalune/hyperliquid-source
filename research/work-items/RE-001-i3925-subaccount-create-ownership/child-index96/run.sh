set -euo pipefail
d=$(dirname "$0")
t=$(mktemp -d -p work)
rustc +1.95.0 -V
objdump --version | head -1
for i in 1 2; do
    rustc +1.95.0 --edition=2021 -O "$d/row.rs" -o "$t/r$i"
done
cmp "$t/r1" "$t/r2"
sha256sum "$t/r1" | cut -d' ' -f1
python3 -B "$d/follow.py" "$t/r1"
for range in 285d01d:285d0c2 26fe747:26fe794 26fe7cc:26fe7ff 26f6cc4:26f6d11 26f6d32:26f6ddc; do
    objdump -dMintel --start-address=0x${range%:*} --stop-address=0x${range#*:} artifacts/node/115/hl-node | sed 's/[[:space:]]*$//'
done
