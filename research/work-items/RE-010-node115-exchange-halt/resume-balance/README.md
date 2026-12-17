# RE-010 #3920 · Resolve five HIP-3 resume leaf calls

DEX registry, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d31c5e1463b5e3a16d1983e18c33f7db701b5867. The
[prior registered leaf](../../RE-002-node115-btree-strides/) has
five unresolved PLT32 fields. The [resume set build](../resume-tracking/)
reaches this leaf via 0x51d6a30 and 0x4d2fe70 from two HIP-3 checks.

## Evidence

At repository root reproduce both resume-tracking builds as documented
there, keeping work/resume-A and work/resume-B. Then run

```sh
p=research/work-items/RE-010-node115-exchange-halt/resume-balance
for i in A B; do
  python3 -B "$p/verify.py" resume-$i > work/balance-$i.log &&
    cmp "$p/offline.log" work/balance-$i.log || exit 1
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Both builds produced the [same results](offline.log). Versions, full
compiler and placed bytes, decoded operands, ELF VAs and exclusive
readelf FDE ends appear there. Static comparison only. PT_LOAD VA
minus file offsets are zero for literals, 4096 for code and 8192
for Location records. Both copies agree with the compiler messages,
node.rs path through the RELATIVE addend, length, line and column.
48 payload references across 19 compiler symbols passed, including
24 Locations. Last-byte mutations failed. memcpy and memmove use
named GLOB_DAT imports. The allocator and panic slots have verified
RELATIVE destinations, with implementation identity outside this test.

## Implementation and comparison

Use the first leaf 0x1d4c230 and its three observed callees as references.
Transfer literal and Location addresses by separate deltas from the
two parent removal panic sites. Hold GOT slots fixed. For the second
family place each compiler balancing section at every same-size FDE
start in the executable load segment, applying S - P - 4 to each
four-byte compiler relocation. Each has two exact candidates among
30 merge, 30 left and 35 right starts respectively. The second leaf
before binding its five direct calls reproduces the registered
1539-byte prior candidate exactly (1519 equal positions).

All eight symbol-consistent triples were tried. Only this combination
matches the full caller. This is finite selection using caller bytes.
The seven losing hashes and byte differences remain in the log.

| Leaf field offsets | Callee | Selected VA | Other matching body |
|---|---|---|---|
| 0x151 | merge_tracking_child_edge | 0x4ca0b00 | 0x4ca1e10 |
| 0x162, 0x5ae | bulk_steal_left | 0x4c92c00 | 0x4c942a0 |
| 0x180, 0x5c8 | bulk_steal_right | 0x4c98ed0 | 0x4c9c670 |

## Results and limitations

Across two leaves and six selected callees, 6509 of 6988 positions
agreed before relocation and all 6988 afterwards. Zero raw object
matches, eight placed matches, zero masks. All 120 single-field
corruptions failed. No inference of original types or unique layout
from equal bodies. No full gate or additional intervals requested.

Controller candidate for node115-coll-w12-4d1ba20, rust-alloc dependency,
[0x4d1ba20,0x4d1c023). The complete placed hex on the final
`before 1471 after 1539` line hashes to
`780bd1998f347f56792feca37946940f83e1d731f12a6b22a7078e1229267265`.
Retain the original comparison if independent prediction is required.
Next seek a distinct source caller fixing this choice without using
the five measured displacements.
