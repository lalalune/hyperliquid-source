# RE-001 #11362 · Recursive order record

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 91378dd8e075d884618b66155124f7013f4cb22e. Scope is this folder.
Propose info-api, L4 order MessagePack serializer, for the historical
unknown at ELF VA [0x25ddf30,0x25de4a9), FDE 0x11223f4. The functional
role is inferred from the schema and recursive callers. Original crate
and type names remain open. Controller candidate is an extent mismatch
only, 1401 target bytes and 982 source bytes. No aligned credit or gate.

## Evidence

Previous direct-* packets tested individual fields. The new MIT probe
serializes one 168-byte recursive record with all 16 fields. Both bodies
pass 16 to the map and array writers. The compiler exposes 14 keys as
PC32 references in the parent and two in field helpers. The target writes
coin, side, limitPx and sz inline, including overlapping stores for
limitPx. The other ten parent references agree with the object data.
Timestamp and children are immediate bytes in their target helpers.
The recursive collector at 0x22521f0 calls this FDE four times.

| Keys in order | Record offsets in both bodies |
|---|---|
| coin, side, limitPx, sz | 8 and 16, 144, 96, 104 |
| oid, timestamp, triggerCondition | 112, 120, 32 and 40 |
| isTrigger, triggerPx, children | 145, 128, 48 |
| isPositionTpsl, reduceOnly, orderType | 146, 147, 80 and 88 |
| origSz, tif, cloid | 136, 165, 148 |

The comparison checks the ordered R14 accesses, key bytes, and all
31 source and 35 target call sites in address order. Four source string
calls correspond to inline target keys with eight reserve calls.
Remaining sites agree by role, including the cleanup path. This does
not establish equivalent branches or register assignments. The source
passes side by value and the target passes its address. Writer +27
selects named mode. Text file offsets equal VA minus 4096.

## Reproduce

Run at repository root on Linux x86-64 with offline cached dependencies,
Rust/Cargo 1.95.0, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
No capture or probe execution. Build uses the dynamic-cloid lock with
the existing rmp 0.8.14 made direct, the direct-amount allocator setup
and formatter, and the repository Tif. The replay imports ELF readers
from direct-amount. Use fresh work paths.

    set -eu
    p=research/work-items/RE-001-node115-function-owners/direct-order-record
    bash "$p/build.sh" work/full11362n negative
    for i in a b; do
        bash "$p/build.sh" work/full11362$i
        python3 -B "$p/replay.py" work/full11362$i work/full11362n > work/full11362$i/result
        cmp work/full11362$i/result "$p/offline.log"
    done

## Implementation and comparison

A first generic serializer produced 4268 bytes. Explicit field helpers
with default inlining produced 1863. LLVM inline threshold 100 exposes
all four early keys and both length calls. Two clean builds agree.
Swapping limitPx and sz storage reverses the 96 and 104 accesses.
Changing triggerPx to triggerPy alters the corresponding key.

| Same-object helper | Raw | Placed |
|---|---|---|
| Amount 0x260e470 | 129/153 | 153/153 |
| Tif option 0x260eef0 | 126/138 | 138/138 |
| Client ID option 0x260ee30 | 169/185 | 185/185 |

Only logged PLT32 and GOTPCREL operands are placed using destination
or slot minus operand VA minus four. All 476 single low-bit flips fail.
Keep prior adapter registrations without duplicate credit. Timestamp,
children and flags in this build differ in extent. No transitive helper,
exception-table, whole-image or runtime equivalence. Next classify the
four non-collector direct references and check their record projections.
