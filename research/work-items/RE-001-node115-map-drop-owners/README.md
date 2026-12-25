# RE-001 #3929 · L1Map drop ownership across eight components

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs and exclusive ends. Static analysis and compile-only Rust.
Reference 7d6b824a752ef90a868438a85a7b3ec62036a9b6. The allocation
snapshot is 2a6a8456035edce8018bdf127da070c4a8f8ebea plus the 19
[record-drops](../RE-001-node115-record-drops/README.md) additions,
five [metadata drops](../RE-001-node115-perp-meta-copies/README.md)
and two dependency windows here.

## Evidence

The ABCI visitor at 0x4504270 uses descriptor 0x648dee8 whose drop
0x44e13c0 calls VecDeque::drop at 0x458ea60. The Foundation JSON reader
at 0x3caac10 calls the same function at 0x3caaf2e and 0x3caaf89. Its
four cleanup branches call 0x3d010c0 which calls that deque drop
again at 0x3d0115c. The [margin table visitors](../RE-001-node115-foundation-margin-table-rows/)
identify a 72-byte row. The 302-byte cleanup is a wave 2
core::ptr::drop_in_place over a Result containing an L1Map.

[review.py](review.py) follows that comparison through all three
Foundation L1Map drop packets. It reads the registered start and end,
actual FDE, original Rust symbol, pre-placement object code and RELA
fields. Each start must have at least one incoming direct branch,
address load or ELF RELATIVE slot in the pinned scan. Caller columns
are containing FDEs. [drops.tsv](drops.tsv) indexes the original
verify_result.json records by wave and zero-based index. Wave 3 also
uses w2 in IDs, so grouping by prefix would give the wrong counts.

| Wave | Same registry ID | Alternate first-party ID | Already rust-core | Total |
|---|---:|---:|---:|---:|
| 1 | 265 | 83 | 77 | 425 |
| 2 | 195 | 2 | 63 | 260 |
| 3 | 85 | 0 | 2 | 87 |

All 772 physical starts match core drop glue in the probe. They form
112 groups by fixed bytes and operand offsets and 324 after including
the ordered destinations. Two independent builds per wave reproduced
the committed comparisons. [builds.log](builds.log) records the results.
The previous registration IDs are retained. I propose holding the 630
first-party allocations outside Foundation as shared compiler-generated
glue, consistent with the 142 prior core allocations. This is an
ownership inference. The layout templates cannot establish unique
original types or rule out inlined application code. Leave all existing
registry labels unchanged pending review.

## Implementation and comparison

[operands.tsv](operands.tsv) gives 2,796 four-byte operands. The three
original probes predict the allocator GOT and resume PLT displacements.
The replay checks these bytes and compares the original unplaced
objects after zeroing only their relocation fields. Every other
PC32, PLT32 or GOTPCREL field is decoded and checked for an instruction
boundary and destination. The 139 PC32 LEAs address seven-entry jump
tables. [tables.tsv](tables.tsv) compares each signed table-relative
target to its object relocation, removing the entry offset from the
addend. All 973 offsets agree and target instruction boundaries.
The frame comparisons include range, CIE, CFA program, LSDA and types,
allowing trailing CFA nops and symbolic personality vs 0x5cad7b0.
Each corrupted first opcode must fail comparison.

Two direct jump destinations lacked registered windows. The wave 3
Result drops jump at 0x18902df and 0x4864aef. [tree.rs](tree.rs)
models the destination as BTreeMap of vector values. The 0x194
length offset of the iterator's node is consistent with eleven
12-byte keys and eleven 24-byte vectors after eight header bytes.
The inner loop advances 328 bytes and passes +16 to the payload drop.
The payload is opaque. Its noinline destructor only preserves a call
boundary. No data type or behavior is inferred from the stand-in.

| Caller | Destination | Raw | Fixed | Guard | Guard fixed |
|---|---|---:|---:|---|---:|
| 0x1890290 | 0x247b8b0 | 333/372 | 332/332 | 0x2433a10 | 244/244 |
| 0x4864aa0 | 0x5249c70 | 334/372 | 332/332 | 0x51bd5e0 | 244/244 |

[check.py](check.py) scans all 73 equal-size FDEs. Only these two match.
Each has ten four-byte PLT32 or GOTPCREL fields with addend -4.
One body, two distinct bindings. The 276-byte guards are prior evidence
and get no additional registration. [census.json](census.json) records
raw differences, frame data, symbols, site bytes and helper mismatches.
The four-CGU control gives 283 bytes. A shortened frame or changed fixed
byte fails. A one-bit displacement mutation passes masking and fails
binding. The iterator model matches just 137 fixed bytes against
0x2445e60 and 0x51de1f0. The 11-byte payload probe cannot reproduce
0x2309b80 or 0x5b1d0f0 (4242 and 4460 bytes). These dependencies
remain separate from the two rust-alloc comparisons.

## Proposed inventory

[members.tsv](members.tsv) keeps the parent packet's member evidence,
extent and grouping keys. Its replayed edges.jsonl supplies callers,
direct references, pointer slots, entry anchors, Locations and strings.
[inventory.log](inventory.log) records the counts and incoming sites
for the new dependencies. Each physical interval counts once.

| Component | Proposed starts | Aligned | Outside aligned |
|---|---:|---:|---:|
| Foundation | 5640 | 5522 | 118 |
| Serialization | 193 | 193 | 0 |
| Storage | 124 | 124 | 0 |
| Transport | 254 | 243 | 11 |
| Node runtime | 704 | 648 | 56 |
| Consensus | 738 | 696 | 42 |
| ABCI | 2342 | 2324 | 18 |
| Constants | 45 | 45 | 0 |
| Total | 10040 | 9795 | 245 |

Aligned comprises 539 raw, 974 flagged raw and 8282 relocation-only.
Outside aligned are 25 prior comparisons, 20 unequal extents, two
placement holds and 198 open. Four of the seven dependency starts
are direct or table targets of retained members. External unregistered
targets fall from 991 to 987. The proposals are conditional on the
shared-glue allocation and the inherited exclusions. Unresolved indirect
calls, unregistered bodies, non-FDE code, helper identity, data placement
and final linkage preclude an identity claim. No progress change.
Next compare the iterator specialization at 0x2445e60 and 0x51de1f0
using the value layout observed in their callers.

## Reproduce

Bash from repository root on Linux x86-64, Python 3.12, Capstone 5.0.7,
pyelftools 0.33, Rust 1.95.0. First reproduce record-drops and the
metadata packet, retaining the former's work directory in `w`, including
base, out and leaf-{a,b}. Preserve the same eight-refs scan.

```bash
set -euo pipefail
export CARGO_BUILD_JOBS=5 CARGO_NET_OFFLINE=true
p=research/work-items/RE-001-node115-map-drop-owners
for i in 1 2 3; do
    q=research/work-items/RE-001-i3906-foundation-l1map-drops-wave$i
    python3 -B "$q/verify.py" --binary artifacts/node/115/hl-node --double-build
done | diff -u "$p/builds.log" -
for i in a b; do
    bash "$p/build.sh" "$w/leaf-$i" "$w/tree-$i"
    python3 -B "$p/check.py" "$w/tree-$i" | diff -u "$p/offline.log" -
done
python3 -B "$p/review.py" "$w/base" "$w/out" "$w" "$w/review" | diff -u "$p/inventory.log" -
for f in drops operands tables members; do cmp "$p/$f.tsv" "$w/review/$f.tsv"; done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
make verify reproduce catalogue-check
```

For initial generation add --write to check.py and --register to
register.py before make catalogue. Both additions go to dep-rust-alloc-02.
