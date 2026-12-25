# RE-001 #3929 · Clearinghouse vector destruction through two callers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Reference 5635eb07ac with the [Oracle](../RE-001-node115-oracle-receiver/),
[metadata](../RE-001-node115-perp-meta-copies/) and
[OutcomeTracker](../RE-001-node115-outcome-drops/) packets. Foundation
and ABCI research allocations, rust-core ownership. No gate requested.

## Evidence

All coordinates are ELF VAs with exclusive ends. [check.py](check.py)
confirms that the ABCI visitor at 0x3d67690 loads 0x647a010 at
0x3d67701. The descriptor specifies drop 0x3d93110, size 1296,
alignment 8, visitor 0x4504270 and final pointer 0x43d1030.
This joins the [row projection](../RE-009-node115-clearinghouse-root-layout/)
to a distinct fourth drop body for the same 19-field layout.
The other three [parents](../RE-001-node115-oracle-receiver/) call
a separate 376-byte metadata destructor. This one loops over 32-byte
rows, tests the niche at +48, drops the deque via 0x458ea60 or the
tree iterator via 0x393dd50 and releases the buffer at +24.
Calls to 0x3d91d30 pass +328 on normal and exceptional paths.

The .text E8/E9 scan retains only direct call or jump sites decoded
from covering FDE starts. [census.json](census.json) stores the
38 sites in 17 callers with the 0x510 stride in the preceding 12
bytes. Two are 0x3f28fa0 and 0x3f2900f. Their parent 0x3f28f40
also handles a 40-byte error allocation. Tag zero tests the message
length and tag one loads the I/O error for 0x3f38b20.
Its own direct caller 0x3fcf3f0 reaches 0x38b1700, 0x3ef3560 and
both destructors. The two Result cleanup calls are at 0x3fcf648
and 0x3fcf657. These observations and the
[reader comparisons](../RE-001-node115-json-row-result-drops/)
support a serde_json Result interpretation. Indirect callers beyond
the descriptor and callers outside the scanned FDEs remain open.

## Implementation and comparison

[parent.rs](parent.rs) combines the independently modeled metadata
and Oracle parent layouts. The compile-time assertions check every
dropping field offset. The three large children at +96, +328 and
+888 use size-preserving stand-ins with potentially unwinding drops.
They do not reproduce the children. Primitive types, map keys and
non-owning fields remain hypotheses. The release dependency graph is
the archive value ownership lock, including serde_json 1.0.157.
Two builds with Rust 1.95.0, ThinLTO, 16 CGUs, import limit 45 and
overflow checks give the same [unplaced bodies](bodies.bin).

| Start | End | Raw | Fixed | RELAs | Equal-size peers | Fixed matches |
|---|---|---:|---:|---:|---:|---:|
| 0x3f28f40 | 0x3f2903e | 224/254 | 222/222 | 8 | 166 | 1 |
| 0x3d93110 | 0x3d934e6 | 869/982 | 862/862 | 30 | 20 | 1 |

The Result relocations select the promoted row symbol. The local
copy has identical unplaced bytes and gets no separate credit.
Only four-byte PLT32 and GOTPCREL fields with addend -4 are masked.
The replay checks the ordered symbols and destinations, allocator
and panic slots and resume PLT. It compares CIE, CFA and exception
information allowing trailing zero padding and symbolic personality
versus 0x5cad7b0. A changed initial opcode and shortened frame fail.
One-bit changes in every operand survive masking and change the
decoded binding. Exporting the I/O error destructor directly in
place of the optional destructor gives LEA instead of MOV at
Result offset 136 and fails with 221/222 fixed bytes.

[offline.log](offline.log) records six supporting matches including
the deque, guard and item, plus nine unequal-extent callees. The
I/O drop emits 170 versus 206 bytes. The Oracle comparison uses a
separate build. Transitive callee, vtable, data placement, unwind
linkage and whole-ELF identity remain unresolved.

## Inventory

Two complete rust-core FDEs, 1236 bytes, zero raw-equal, two
relocation-qualified. [inventory.py](inventory.py) checks disjoint
starts against the [proposed members](../RE-001-node115-map-drop-owners/members.tsv)
and the four preceding packets. One retained ABCI member targets
the row through its descriptor. External unregistered destinations
fall from 984 to 983 on the pinned graph. The eight-component
proposal stays at 10040 starts, 9795 aligned and 245 outside.
Next test the three 1299-byte parents at 0x3031ba0, 0x3d13b50
and 0x3f44450 that call the same row drop.

Main registered 0x3f28f40 first (RE-008-staking-json-newtype-readers). Its comparison stays here without a window.

## Reproduce

Bash from repository root on Linux x86-64 with Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. Keep the Oracle replay's work
directory with leaf-a, leaf-b and out/edges.jsonl. No binary execution.

```bash
set -euo pipefail
p=research/work-items/RE-001-node115-clearinghouse-vector
for i in a b; do
    bash "$p/build.sh" "$w/leaf-$i" "$w/vector-$i"
    python3 -B "$p/check.py" "$w/vector-$i" | diff -u "$p/offline.log" -
done
python3 -B "$p/inventory.py" "$w/out/edges.jsonl" | diff -u "$p/inventory.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
make verify reproduce catalogue-check
```

Initial export appends --write to check.py and --register to
register.py before make catalogue. Both rows go to dep-rust-core-02.
