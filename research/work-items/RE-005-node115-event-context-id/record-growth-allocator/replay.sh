set -eu
p=research/work-items/RE-005-node115-event-context-id
d=$p/record-growth-allocator
bash "$d/build.sh" "$1"
rustc -V
gcc --version | head -1
objdump -v | head -1
sha256sum artifacts/node/115/hl-node src/node115-event-context-id/ledger_append.rs "$d"/{probe.rs,Cargo.lock}
objdump -r "$1"/release/deps/*ledger*.o | grep -A6 'RELOCATION RECORDS FOR .*11finish_grow'
PYTHONPATH=$p/record-token-failure python3 -B "$d/check.py" "$1/release/probe"
