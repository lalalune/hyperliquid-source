# RE-010 #3919 Funding collector to driftsort_main joint link

Exchange, MIT, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference 499753bcc4bbcf639ece5f1dbb5231af9bdaf23a.

## Reproduce

From root with cached locked dependencies and fresh directories

    p=research/work-items/RE-010-node115-exchange-funding/key-drift-pair
    for i in a b; do
        bash "$p/run.sh" work/drift3919-$i >work/paired-$i.log
        cmp "$p/offline.log" work/paired-$i.log
    done
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: key-linker supplied an absolute address for
driftsort_main. Now the collector relocation at ELF VA 0x22c08a9
binds the actual base CGU 3 Rust definition in the same locked
collector build. Link both object orders with section GC, four-byte
EH input alignment and target-informed section placements. Compare
[0x22c06b0,0x22c08e8) and [0x4f3a3e0,0x4f3a4f5) against actual
FDE ranges. Verify all 18 calls including indirect slot contents.
Remaining external definitions use the prior map plus the direct
drift call at 0x4f3a488 to 0x4f619f0. No masking or instruction edits.

Runtime logs: offline.log contains versions, inputs, raw bytes,
EH header rows, displacements and addresses. Both target FDEs point
to 0x103d604. GNU ld shares that CIE and reproduces all 32 bytes.
LLD shares one at +24 with the same resolved personality slot.
Both reproduce all 52 LSDA bytes and both CFI programs up to padding.

| Link order | Collector equal / 568 | Sort equal / 277 | Frame sizes vs 84,76 |
|---|---:|---:|---|
| GNU collector first | 563 | 274 | 88,76 |
| GNU sort first | 563 | 274 | 84,80 |
| LLD collector first | 563 | 273 | 88,80 |
| LLD sort first | 564 | 275 | 88,80 |

Test results: two identical independent logs. Only GOT operand
bytes differ in code. Moving the callee 16 bytes leaves the caller
identical and changes exactly its sort slot in each link. GNU ld
reproduces only the final frame extent in each ordering. The sort
frame matches 67/76 and collector 75/84 when last. Differences
are confined to CIE, PC and LSDA references at compact placements.
Retain both larger extents. No simultaneous frame identity.

## Limits

Static comparison only. Global placement and the remaining helper
implementations are open. No new window or gate. Next link the
recursive drift and quicksort edges from this same Rust build.
