set -eu
q=$(dirname "$0")
mkdir -p work
rustc -Vv
readelf --version | head -1
objcopy --version | head -1
for i in 1 2; do
    rustc --edition 2021 -O --crate-type lib --emit obj "$q/adapter.rs" -o work/i3926-adapt$i.o
done
cmp work/i3926-adapt{1,2}.o
python3 -B "$q/compare.py"
sha256sum artifacts/node/115/hl-node
cmp work/i3926-adapter.json "$q/records.json"
for name in adapt drop_in_place; do cmp "work/$name.hex" "$q/$name.hex"; done
