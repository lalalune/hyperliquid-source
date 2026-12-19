# RE-004 #3908 · Spot TWAP signal cleanup dependencies

Assets, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base f8b2d5e869. Static ELF virtual addresses with exclusive ends.

Can the removal signal use both real compiler-generated cleanup paths
alongside the removal and view functions? The [earlier linked model](../RE-004-node115-spot-removal-signal/)
used an opaque error drop and matched only the tag-4 subset of the event
drop. The [sweep experiments](../RE-004-node115-spot-sweep-trees/)
already placed the error chain in a separate build. Here the complete
event destructor places in the same object as that chain and the
signal. These FDEs already have registry coverage. **No additional windows or gate change.**

## Evidence

Six direct calls at 0x2d2ec26, 0x2d31455, 0x2d3265b, 0x2d329a5,
0x2d34731 and 0x2d34f45 reach 0x2d32af0..0x2d32dde. The E8/E9 scan
decodes hits from their enclosing FDE. Indirect callers remain unknown.
The removal call at 0x2d32b38 passes the account copy and key. On failure
the caller copies 112 bytes from rsp+16 to rsp+512 before calling
0x2df6730 at 0x2d32baa. Removal emits tag 212. Its entry at 0x615964
in the first error table selects the return path at 0x2df68cf.
The caller separately releases a reason with positive byte capacity.

On success 0x2d32c50 and 0x2d32c5f select the running and trigger views.
The growth call at 0x2d32d6b has a landing pad at 0x2d32da7. Its call
at 0x2d32db2 reaches 0x2ddd6e0 with the 712-byte event. The switch at
0x6156d0 selects +0xe3 for the observed tag 4. This frees the view key
and tests the reason. A different arm, +0x11a, iterates over 648-byte
elements. The two cleanup calls in the compiler object refer to local
.text sections. The checker follows those relocations and requires
their definitions in that same object.

| Complete FDE | Raw equal / extent | RELA fields | Table entries |
| --- | ---: | ---: | ---: |
| Error 0x2df6730..0x2df6918 | 448 / 488 | 12 | 156 + 26 + 7 |
| Event 0x2ddd6e0..0x2dddbaa | 1150 / 1226 | 20 | 8 |
| Inner 0x2dfd080..0x2dfd204 | 360 / 388 | 8 | 36 |
| IO 0x2df7230..0x2df7301 | 189 / 209 | 5 | 0 |
| Nested 0x2dffc10..0x2dffcf2 | 210 / 226 | 4 | 0 |
| Event node 0x2df90b0..0x2df91d9 | 253 / 297 | 11 | 0 |
| Recursive child 0x230af10..0x230b039 | 261 / 297 | 9 | 0 |

## Implementation and controls

compose.py specializes the MIT [error layout](../RE-005-node115-error-drop-glue/candidate/src/tags.rs)
to the removal ABI using a 16-aligned non-owning carrier. It uses the
[exchange inline pair and nested layouts](../RE-010-i3919-exchange-flush-records/probe/exch/src/lib.rs)
and the [iterator probe's](../RE-010-i3919-exchange-iter-records/)
PhantomPinned control. many.rs drops the vector elements by index before
freeing storage. Direct Vec drop outlined the loop in a 1232-byte build.
Iterating by reference produced 1226 bytes but advanced by byte count
and matched only 676 raw positions. The index loop preserves the element
count and separate pointer increment. Neither pinning nor the original
variant declarations are established by this experiment.

The first combined build gave a 196-byte event node and outlined the
vector loop. children.rs separates the outer collection from its
recursive contents and drops each initialized slice before freeing the
vector. This reproduces both 297-byte bodies alongside the complete
event cleanup. Calls at 0x2df9110 and 0x2df9180 have object PLT32
operands to the child. At 0x230af70 and 0x230afe0 the child calls
itself. The assembler resolved those two displacements within the
section, so the comparison requires raw equality there. The checker
also verifies each destination. Nested test vectors exercise zero,
one and multiple 168-byte elements. The distinction between the two
Rust types is a model choice.

[comparison.json](comparison.json) retains raw code, destinations, field
offsets, symbols, addends, FDEs, CFI and LSDA call intervals. All 3131
bytes in the table above agree after S+A-P placement of 69 decoded
four-byte PC32, PLT32 or GOTPCREL operands. No additional masks.
The error table base addends are -4, 620 and 724. The 233 reverse PC32
entries must resolve to instruction starts, including every default.
CFI agrees ignoring trailing zero padding. LSDA call-site prefixes
agree. Full action/type tables, personality and linked placement remain
open. The verifier rejects a low-bit change to each source byte, a
one-byte shift of each binding and truncation of each function.
The allocator slot 0x64df4a0 resolves to 0x635de30. The unwind PLT
at 0x63f0a50 uses the _Unwind_Resume jump slot at 0x64ee178.

## Reproduce

Run from the root on Linux x86-64. The script uses the
[locked dependency set](../RE-012-info-error-cleanup-115/Cargo.lock)
from the shared error probe, rustc 1.95.0, 256 codegen units, ThinLTO,
overflow checks and save-temps. It compares two builds, verifies the
retained evidence and executes only synthetic Rust tests. The tests
include all 16 paired map representations, success through both views,
allocated and empty reasons on a miss at keys zero and u64::MAX,
and vector ownership cases. Tool versions and hashes are in offline.log.

```sh
p=research/work-items/RE-004-node115-spot-signal-cleanups
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" >work/spot-cleanups.log
cmp "$p/offline.log" work/spot-cleanups.log
objdump -d -Mintel --start-address=0x2d32af0 --stop-address=0x2d32dde artifacts/node/115/hl-node
make verify catalogue-check
```

Initial recording used check.sh --generate. No captured program ran.

## Limitations

The caller still has 748 compiled bytes versus 750, 112 equal positions.
The r13/r15 assignment, copy schedules and epilogue CFI advance differ.
The earlier instruction and copy-flow checker rejects seven mutations.
No caller qualification follows from matching its callees. Both stores at
0x2d2f510 and 0x2d2d020 and views at 0x2a81550 and 0x2a80cb0 retain
their placements. Four removal subhelpers still differ as logged.

The event children 0x23023a0, 0x2dfdc40 and 0x2e022c0 agree after
placement. The cursor 0x24432e0 has 770 residual bytes out of 938.
The six-unit sweep probe previously matched this cursor with a different
event body. Dynamic drop targets, vtable contents, lookup internals,
external runtime and whole-ELF identity remain open. Next isolate the
tree cursor instantiation while preserving the event and recursive calls.
