set -euo pipefail
d=$(dirname "$0")
tmp=$(mktemp -d)
for i in 1 2; do
    rustc +1.95.0 --edition=2021 -O "$d/handoff.rs" -o "$tmp/h$i"
done
cmp "$tmp/h1" "$tmp/h2"
python3 -B "$d/check.py" "$tmp/h1"
objdump -dMintel --start-address=0x285cb93 --stop-address=0x285d19b artifacts/node/115/hl-node | sed 's/[[:space:]]*$//'
