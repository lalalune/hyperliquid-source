# RE-010 #3919 Funding set builder calls

Exchange, Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 335c9f554fe44da7ea5204d5ff556a582cf095ba. Static only.

## Reproduce

From repository root with the locked rsc5_nearfix_rv2 package cache

    p=research/work-items/RE-010-node115-exchange-funding/key-builders
    for d in build rebuild; do
        bash "$p/../long-key-sort/build.sh" "work/i3919-sort/$d"
        bash "$p/run.sh" "work/i3919-sort/$d" | cmp "$p/offline.log" -
    done
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: both funding collectors in auxiliary-set call builders
whose sole remaining relocation is PLT32 at +143. Linked ELF VAs follow.

| Caller | Collector call | Complete builder FDE | Predicted bulk_push |
|---|---|---|---|
| 0x54b79fb | 0x5346e51 | [0x51d1410,0x51d14f4) | 0x4ca9df0 |
| 0x2be0c2b | 0x22c0844 | [0x243c5e0,0x243c6c4) | 0x1cf0b40 |

The q8 Rust object identifies the exact callee symbol for the borrowed
u64 set. Its complete compiler section agrees with each registered fill
outside 25 compiler fields (1525/1525 bytes). Both earlier placed fill
bodies separately match all 1625 target bytes. Predict the closer of
these two placements for each builder, independently of the operand.
This is a tested placement inference. The three allocator slots and
unwind PLT entry retain prior bindings. Each displacement is destination
minus field VA minus four.

Runtime logs: offline.log includes tool versions, xrefs, prior body
hashes, object symbols, all builder bytes and control outcomes. The
long-key-sort replay pins the harness inputs and checks both sort edges.

Test results: both existing independent build trees gave identical logs.
Each builder goes from 208/228 compiler bytes and 224/228 prior to
228/228 linked with zero residual masks. Opposite fill and both endpoint
bit flips rejected for each. Base make verify passed.

## Remaining gaps

Controller replacements node115-rsc-51d1410 and node115-rsc-243c5e0
use linked hex as rust-alloc. No new windows or gate. No inference
of unique source types, allocator behavior or whole-node equivalence.
Next place the begin-block collector and its filter against these edges.
