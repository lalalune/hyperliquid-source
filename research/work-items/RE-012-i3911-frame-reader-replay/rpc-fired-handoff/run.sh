set -euo pipefail
q=$(dirname "$0")
node=artifacts/node/115/hl-node
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $node" | sha256sum -c -
rustc +1.95.0 -Vv
python3 -V
objdump --version | head -1
for span in 5cf2dd9:5cf2de3 5ceaa20:5ceaae0 5ceab9f:5ceac19 5cf657f:5cf659d 5cf63d7:5cf63dc 5cf2e90:5cf2eb8 5ab4a42:5ab4a47 5cf6880:5cf68a5 5ab4b2d:5ab4b32 5ab57d5:5ab57db 5ab53f8:5ab5439 ; do
    objdump -wd -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$node"
done
for i in 1 2; do
    rustc +1.95.0 --edition=2021 -O "$q/model.rs" -o "$tmp/model"
    "$tmp/model" > "$tmp/expected$i"
done
cmp "$tmp/expected1" "$tmp/expected2"
cut -d' ' -f1-6 "$tmp/expected1" | python3 -B "$q/race.py" | tee "$tmp/raw"
grep '^[0-9]' "$tmp/raw" | diff -u "$tmp/expected1" -
echo "matched $(wc -l < "$tmp/expected1") rows"
