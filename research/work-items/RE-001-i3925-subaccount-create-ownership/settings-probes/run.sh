set -euo pipefail
d=$(dirname "$0")
t=$(mktemp -d -p work)
rustc +1.95.0 -V
objdump --version | head -1
for i in 1 2; do rustc +1.95.0 -O --edition=2021 "$d/probe.rs" -o "$t/p$i"; done
cmp "$t/p1" "$t/p2"
python3 -B "$d/check.py" "$t/p1"
for pair in 4716f00:4716fd3 3ee6280:3ee63bc 26fe590:26fe6cc; do
    objdump -dMintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node | sed 's/[[:space:]]*$//'
done
