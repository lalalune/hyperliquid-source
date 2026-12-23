set -eu
p=research/work-items/RE-005-node115-event-context-id
d=$p/record-growth
n=artifacts/node/115/hl-node
rustc -V
objdump -v | head -1
sha256sum "$n" src/node115-event-context-id/ledger_append.rs
bash "$d/build.sh" "$1"
objdump -r "$1/libledger.rlib" | grep -A4 'RELOCATION RECORDS FOR .*8grow_one'
objdump -d -Mintel --start-address=0x51ca51f --stop-address=0x51ca56d "$n"
objdump -d -Mintel --start-address=0x5962a80 --stop-address=0x5962ae4 "$n"
for f in "$n" "$1/linked"; do readelf -Wr "$f" | grep ' memcpy@'; done
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=$p/record-token-failure python3 "$d/check.py" "$1/linked"
rustc --edition 2021 -O "$d/test.rs" --extern ledger="$1/libledger.rlib" -o "$1/test"
"$1/test"
