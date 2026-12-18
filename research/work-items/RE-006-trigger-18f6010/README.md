# RE-006 #3915 · TriggerOrder and PerpData field dispatch

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9e2cb512dd. Which TriggerOrder reader belongs to each market,
and does the same MessagePack dispatch table layout cover PerpData?

## Evidence

ELF VAs. Every TriggerOrder reader in the table spans 5,344 bytes
from the indicated start. Its call at +0x277 identifies OrderCore,
+0x1dd selects Trigger and +0x93b selects the 777-byte byte visitor.
These offsets refer to instructions. The GOT displacement at +0xb8
selects slot 0x64e2af8 for Spot or 0x64e2c20 for Perp. The labels are
inferences using the price path in RE-006-order-readers-19c5200.
Swapping the markets contradicts both the core link and the slot.

| Market | Reader | OrderCore | Trigger | Byte visitor |
|---|---|---|---|---|
| Spot | 0x18f6010 | 0x1abd6f0 | 0x1b20940 | 0x1839d10 |
| Perp | 0x1915d20 | 0x19c5200 | 0x1941ce0 | 0x1839a00 |
| Spot | 0x30480b0 | 0x32642d0 | 0x321eb00 | 0x2fbfa10 |
| Perp | 0x32e8ad0 | 0x32c1970 | 0x32ae180 | 0x2fbfd20 |
| Spot | 0x49d8030 | 0x4b4e780 | 0x4bfc090 | 0x4812030 |
| Perp | 0x4b70950 | 0x4a73e70 | 0x4bc1980 | 0x4811d20 |

The 5,514-byte PerpData readers have two additional jump tables.
Their +0x12a5 call selects the byte visitor.

| Reader | Dispatch base | Visitor | Bytes |
|---|---|---|---|
| 0x18e0910 | 0x4c11a0 | 0x184f600 | 979, excluded |
| 0x306b120 | 0x66bac4 | 0x2fd6340 | 756 |
| 0x48a23b0 | 0x801b78 | 0x4826f50 | 756 |

incoming.txt gives caller start, site and destination from a rel32 scan
of .text. Capstone verifies 29 calls from actual FDE starts, including
eight internal edges. Callers beyond the lane are witnesses only.
The complete half-open ranges and hashes are in windows.json.

## Reproduce

From the repository root on Linux x86-64, run the build loop in
[the reader packet](../RE-006-order-readers-19c5200/README.md#reproduce)
through `done` with the same RE-008-fam-a-order-decoders/state source,
Cargo.lock, rustc 1.95.0, 16 CGUs, ThinLTO and overflow checks.
Use GNU c++filt, Python with pyelftools 0.33 and Capstone 5.0.7.
Static comparisons only.

```bash
set -eu
p=research/work-items/RE-006-trigger-18f6010
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/trigger.py" work/book-a work/book-b >work/trigger.log
cmp "$p/offline.log" work/trigger.log
python3 -B -m unittest tests.test_fam_a_order_decoders_115
```

Use --generate for bodies.bin and windows.json or --register followed
by make catalogue to replace only these entries in fam-a-order-decoders.json.
The earlier comparison remains in prior_candidate.

## Results and limitations

All 16 post-ThinLTO object pairs agree. Four distinct raw bodies cover
17 physical FDEs, with 51,463/54,780 equal bytes before placement.
layout.txt gives length, first operand offset per symbol, then inferred
addresses in increasing reader VA order within the length. The replay
uses the first target reference to bind each symbol or GOT slot and
reuses it across that reader. Applying S+A-P to the 852 RELA fields
leaves 54,780 equal bytes, no masks. This depends on target layout.

The dispatch tables contain 225 and 18 signed displacements per
TriggerOrder and 225, 18, 225 and 6 per PerpData. All 2,880 entries
match and point to decoded instructions. The replay checks record
lengths, keys, Expected vtables, GOT references, CIEs, FDEs and
15 LSDAs. Panic locations use the vendor path and length from #115.
Single-byte changes, shifted fields, changed table entries, damaged
frames and short or long bodies fail the checks.

The PerpData visitor at 0x184f600 is separately allocated to risk.
This build produces 756 bytes there and fails the extent check.
The two error drops at 0x30273d0 and 0x300da10 differ outside
relocations at +26/+27 and +33/+34 respectively. Other helper
comparisons check non-relocation bytes only. No transitive helper,
full component, runtime, whole-ELF or gate claim. Next test whether
the alternative error layout also reproduces these two drops.
