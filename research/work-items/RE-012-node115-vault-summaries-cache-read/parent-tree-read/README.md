# RE-012 #3921 | Parent child addresses through vault selection

Info API, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and target reference base 2766966b16ef8fedba1ce984a5addb62de1cb8ed.
Only this packet changes. The previous collector replay replaced the whole
child tree with a marker. Here the interpreter follows both recursive calls.

## Reproduce

Linux x86-64, Python 3.12.3, GNU objdump 2.42, rustc 1.95.0 (59807616e).
Run from the root with the vendored dependencies and Cargo.lock.

```bash
set -e
d=research/work-items/RE-012-node115-vault-summaries-cache-read/parent-tree-read
for i in a b; do
  CARGO_TARGET_DIR="$PWD/work/i3921/$i" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -A warnings" cargo +1.95.0 build --release --offline --locked --bin recon --manifest-path src/node115-info-vault-summaries-select/Cargo.toml
done
bash "$d/run.sh"
python3 -m unittest tests.test_info_vault_summaries_select_115
objdump -d -Mintel --start-address=0x245e760 --stop-address=0x245eb28 artifacts/node/115/hl-node | sed 's/ <.*//;s/[[:space:]]*$//' | cmp - "$d/clone.txt"
```

## Evidence and implementation

Static ELF VAs. See ../disassembly.llvm.txt for collector calls at
0x235d85c and 0x235da10 to 0x294ef80 and its call at 0x294f0b2 to
0x245e760. replay.py requires exact FDEs. clone.txt records the complete
968 bytes including recursion at 0x245e797 and 0x245e867. Observed
allocations use 232 bytes for a leaf and 328 for an internal node.
The first child is at +232. The loop reads each subsequent edge from
+240+8*i, writes its new parent at +0 and edge index at +228, and adds
its count plus one for the separator. Keys split into 16 and 4 byte moves.

The independent Rust client of src/node115-info-vault-summaries-select
inserts keys in reverse order. Compare all ordered key bytes and counts,
allowing different Rust tree shapes. The interpreted destination must
preserve source shape, heights, unique fresh nodes and back links. Source
nodes must stay unchanged. Synthetic depth two uses six children per
internal node. The 12-key case uses leaves of five and six.

## Results and limitations

- Change types: non-ui
- Test results: 18/18 traces in each build, covering exact cutoff, matching
  leader and rejection without allocations. Both 20-to-19 stride mutations
  changed the Rust comparison independently.
- Proof of change: offline.log records tree counts and trace hashes. run.sh
  compares both full traces and both replays.
- Runtime logs: offline.log is offline only. No captured execution.

Allocator and memcpy are simulated. No unwinding, lock, wire response,
or new object byte comparison. No masks, new registrations or gate claims.
Next connect the distinct builder clone to this read path.
