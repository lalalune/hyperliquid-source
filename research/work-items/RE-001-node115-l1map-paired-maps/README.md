# RE-001 #3906 · Which inner map strides fit 0x4db9ea0?

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 53e331988e. One first-party L1Map constructor comparison.
No gate change.

## Observations

The mapped inventory bracketed the .text FDE [0x4db9ea0,0x4dba0b1),
file offsets [0x4db8ea0,0x4db90b1). Starting at three caller FDEs,
the replay verifies direct calls at 0x59c9724, 0x597bafe and 0x59c3cce.
Other callers remain possible. The instruction at 0x4db9eec compares
qwords 168 bytes apart. Short sort 0x53ea990 uses unsigned JAE at
0x53eaa2b and JB at 0x53eaa72. The constructor calls 0x515e450 for
the tree and 0x580c1b0 for the small ring. Duplicate rejection and
its landing pad both call 0x5b25c30, at 0x4db9f30 and 0x4dba07f.

The destructor checks row+8 via NEG and JNO at 0x5b25c43. Ring
capacity is scaled by 16 at 0x5b25c8c. For the tree the loop calls
0x51e0e30. At 0x5b25cdd it loads row+40 and compares against
0x8000000000000000. This ring uses SHL by 3 then LEA with scale
4 at 0x5b25d2d..0x5b25d35, giving 40 times capacity. Its tree
loop calls 0x51e3a10. Unwind from the first loop drops the second
map via 0x5b0ca70 at 0x5b25d87.

## Inference and comparison

The RE-002-node115-harness-rematch-05 entry at 0x5b25c30 cites the
rsc4_l1glue_rv2 Result layout. [rows.rs](rows.rs) instead instantiates
the two observed layouts with the alt-l1map-insert map and uses the
alt-l1map-bulk constructor. The map fields fit u32 keys with u64 and
four-word values. The outer key fits u64. The trailing twelve words
are storage witnesses. Domain types and unused fields are unknown.

Two clean rustc 1.95.0 builds agree. 480/529 constructor bytes are
equal raw, 473/473 outside 14 four-byte PLT32 and GOTPCREL fields.
The replay checks zero source fields, -4 addends, opcodes, symbol roles,
resolved targets, relative slot addends, import identities, resume stub,
CIE and FDE instructions allowing trailing zero padding, and all 60
LSDA bytes. The row destructor matches 338/362 raw and 334/334 outside
seven fields, with 36 equal LSDA bytes.

A 32-byte second inner row keeps the entire compiled constructor
unchanged and still yields a 362-byte destructor. That destructor
fails comparison, first at +164 outside the positive witness fields.
At +256 the shift count becomes 5 instead of 3. [offline.log](offline.log)
lists the mismatching offsets and bytes. Truncation, extension and
a bit flip at each position are rejected for every qualifying function.

Seventeen helper extents qualify, thirteen distinct source bodies.
The ring cleanup uses a separate instance of the row destructor at
0x57e4d00. Its fifth operand targets 0x57d7c70 instead of 0x5b0ca70.
Both second-map cleanups agree with their compiled body and have
identical destinations.

## Comparison with the registered copy

At c6f0aa41fc the #11355 entry for 0x4db9ea0 reuses 0x3cbaa40.
The independent build gives the same constructor body hash and field
positions. This packet checks the calls that the copy analysis marked
as different. The table lists operand offsets from the constructor
start and the raw comparison for each destination in this build.

| Offset | Earlier callee | Callee at 0x4db9ea0 | Raw bytes |
| --- | --- | --- | --- |
| +0x91 | 0x3d94e40 | 0x5b25c30 | 338/362 |
| +0xcc | 0x3891810 | 0x515e450 | 367/411 |
| +0x19e | 0x3ced410 | 0x4de66d0 | 172/194 |
| +0x1b3 | 0x3cf1e40 | 0x4dea780 | 77/92 |
| +0x1e0 | 0x3d94e40 | 0x5b25c30 | 338/362 |

The [cross-check](../RE-001-node115-l1map-address-nonce/differing.py)
decodes these direct calls in both bodies and requires the local
relocation symbol to name the compared helper. It uses the offsets
from `differing_fields` in
[the copy evidence](../RE-001-node115-exact-copy-registration/differing.json).
Other pairs with different addresses can have equivalent referents.
No new coverage is claimed.

## Reproduce

Run at the repository root on x86-64 Linux with Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0. The log includes
the exact commands for 16 codegen units, ThinLTO, overflow checks,
opt-level 3 and the composite-rows allocator driver. Only the
independent Rust tests execute. They cover sizes, offsets, all four
ring/tree combinations, unsigned extrema, duplicates and lengths
0, 1, 2, 20, 21, 64 and 65. [census.json](census.json) retains full
hashes, operands, extents and unwind records.

```sh
p=research/work-items/RE-001-node115-l1map-paired-maps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
python3 -B research/work-items/RE-001-node115-l1map-address-nonce/differing.py
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Regenerate the comparison with census.py --write.

## Remaining gaps

Equal-length misses are 0x51e0e30 (148/938 raw) and 0x5957790
(99/362). Unequal source/target lengths occur at 0x51e3a10
(958/938), 0x5963650 (252/233), 0x4cf8ae0 (4790/3024) and both
long sorts (238/258). Next test the iterator cleanup in a separate
codegen unit to isolate 0x5957790. Allocator internals, further calls,
other data and vtables, final link and whole-ELF identity remain open.
