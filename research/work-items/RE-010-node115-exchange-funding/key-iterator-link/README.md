# RE-010 #3919 Joint funding key traversal and construction

Exchange, MIT, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working and reference revision 5ca9febdcb3adfbfb3ce356c1ae7bbb9e7db90c2.

## Reproduce

From root with cached locked crates and fresh directories

    p=research/work-items/RE-010-node115-exchange-funding/key-iterator-link
    for i in a b; do
        bash "$p/run.sh" work/tree3919-$i >work/tree3919-$i.log
        cmp "$p/offline.log" work/tree3919-$i.log
    done
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: key-drift-pair linked two bodies and supplied
absolute definitions for filter, insertion sort and builder. Remove
these three definitions and feed exchange CGUs 2 through 4 to both
linkers. They bind four collector direct sites and filter's iterator
call at 0x294c743 to compiled Rust in the same locked build.
Retain the compiled sort edge. Inspect all 26 call fields including
GOT contents. External absolute bindings remain target-informed,
including bulk_push from key-builders. No masks or byte edits.

Runtime logs: offline.log records versions, inputs, final symbols,
raw bytes and differences. Linked ELF VAs and actual FDE extents follow.

| Function | Start | Bytes | GNU ld equal | LLD equal |
|---|---|---:|---:|---:|
| Collector | 0x22c06b0 | 568 | 561 | 563 |
| Drift main | 0x4f3a3e0 | 277 | 272 | 273 |
| Filter | 0x294c650 | 301 | 301 | 301 |
| Iterator | 0x2388170 | 528 | 524 | 524 |
| Builder | 0x243c5e0 | 228 | 224 | 225 |
| Insertion | 0x26d2df0 | 114 | 114 | 114 |

Test results: identical logs from two builds. All code differences
fall in indirect call displacements. The iterator and builder LSDA
sections match 16 and 20 bytes including one iterator padding byte.
Iterator LEAs at 0x2388362 and 0x2388371 reference 0x642fbc0 and
0x642e318. The 95-byte navigate.rs path and terminator match at
0x43a956. Both 24-byte locations match after resolving the target
RELATIVE pointers in place of raw zeros. Line/column pairs are
534/47 and 161/36. Both paths call unwrap_failed via 0x64df830.
Shifting only the path by two bytes leaves code identical but
changes both location pointers. Selecting sibling fill 0x4ca9df0
instead of 0x1cf0b40 changes only the builder call operand.

## Limits

Static only. No dynamic loader or panic execution. The linked
layout uses selected addresses and a compact GOT. Preserve the
excluded same-build quicksort at 1407 bytes versus 1391 in the FDE
at 0x4ec44f0. No aligned score there. No new window or gate.
Next compare the reserve and finish_grow pair at 0x231e050 and
0x231dc90, including allocator selection and error exits.
