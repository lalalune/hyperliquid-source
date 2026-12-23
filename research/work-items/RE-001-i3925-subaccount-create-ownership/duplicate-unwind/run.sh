set -euo pipefail
d=$(dirname "$0")
b=artifacts/node/115/hl-node
tmp=$(mktemp -d)
for i in 1 2; do
    rustc +1.95.0 --edition=2021 -O "$d/../reverse-reclaim/reclaim.rs" -o "$tmp/r$i"
done
cmp "$tmp/r1" "$tmp/r2"
python3 -B "$d/trace.py" "$tmp/r1"
for range in 285cbb8:285cbbe 285d17d:285d19b 366ac25:366ac91 1680e60:1680e72 1680e80:1680eac 5c826c0:5c826dd 5c78380:5c78389 63f0a50:63f0a56; do
    objdump -dMintel --start-address=0x${range%:*} --stop-address=0x${range#*:} "$b" | sed 's/[[:space:]]*$//'
done
readelf -rW "$b" | grep '^00000000064ee178 .*_Unwind_Resume'
