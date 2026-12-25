set -euo pipefail
q=$(dirname "$0")
node=artifacts/node/115/hl-node
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $node" | sha256sum -c -
rustc +1.95.0 -Vv
python3 -V
objdump --version | head -1
for span in 5cea7c0:5ceaa17 5cf6880:5cf69bf 5ceafd0:5ceb1a4 5ce29a0:5ce2a76; do
    objdump -wd -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$node"
done
for i in 1 2; do
    rustc +1.95.0 --edition=2021 -O "$q/model.rs" -o "$tmp/model"
    "$tmp/model" > "$tmp/expected$i"
done
cmp "$tmp/expected1" "$tmp/expected2"
cut -d' ' -f1-3 "$tmp/expected1" | python3 -B "$q/replay.py" | tee "$tmp/raw"
grep '^[0-9]' "$tmp/raw" | diff -u "$tmp/expected1" -
echo "matched $(wc -l < "$tmp/expected1") rows"
