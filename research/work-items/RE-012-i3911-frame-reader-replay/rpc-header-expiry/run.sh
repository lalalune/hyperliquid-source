set -euo pipefail
q=$(dirname "$0")
node=artifacts/node/115/hl-node
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $node" | sha256sum -c -
rustc +1.95.0 -Vv
python3 -V
objdump --version | head -1
for span in 5cf2dd9:5cf2de3 5ab4390:5ab43ff 5ab4ab6:5ab4ad7 5cf6880:5cf68a5 5cf6958:5cf695d 5cea8d0:5cea925 5a52490:5a524ea; do
    objdump -wd -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$node"
done
for i in 1 2; do
    rustc +1.95.0 --edition=2021 -O "$q/model.rs" -o "$tmp/model"
    "$tmp/model" > "$tmp/expected$i"
done
cmp "$tmp/expected1" "$tmp/expected2"
cut -d' ' -f1-5 "$tmp/expected1" | python3 -B "$q/header.py" research/work-items/RE-012-i3911-frame-reader-replay | tee "$tmp/raw"
grep '^[0-9]' "$tmp/raw" | diff -u "$tmp/expected1" -
echo "matched $(wc -l < "$tmp/expected1") rows"
