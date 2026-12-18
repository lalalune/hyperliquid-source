# RE-004 #3908 · Which balance writes survive a failed spot update?

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f69ed346ca. Partial reconstruction of one 1,201-byte FDE.
No new window or gate. Both matching support bodies already have owners.

## Reproduce

At the repository root on Linux x86-64 with the locked b19 allocator
dependencies cached locally, run

```sh
p=research/work-items/RE-004-spot-map-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d19aa0 --stop-address=0x3d1a065 "$elf"
objdump -d -Mintel --start-address=0x46decb0 --stop-address=0x46df161 "$elf"
objdump -d -Mintel --start-address=0x3c4b1a0 --stop-address=0x3c4b274 "$elf"
objdump -d -Mintel --start-address=0x46e9fc0 --stop-address=0x46ea01f "$elf"
```

[replay.sh](replay.sh) builds [base.rs](base.rs) and [map.rs](map.rs)
twice with rustc 1.95.0 and four codegen units, checked arithmetic, opt-level
3 and ThinLTO on the final archive. [offline.log](offline.log) is stdout
from the initial run with `--write`, including tool versions and source hashes.
Only the independent test executable runs. No captured execution.

## Observations

All coordinates are ELF VAs with exclusive ends. The caller 0x3d19aa0
loads byte +0x284 of its RDX argument at 0x3d19abe. It stores a byte at
RSP+15 and forms an XOR-1 byte at RSP+14 at 0x3d19d76..0x3d19d7f.
At 0x3d19d88..0x3d19ddd it assembles eight pointers. The call at
0x3d19df0 passes this context in RDX, the two input records in RSI by
address and the output address in RDI. The next call passes that output
to [0x46e0fe0](../RE-004-spot-product-115/README.md).

0x46decb0..0x46df161 (FDE 0x12bcf2c, LSDA 0x348578) tests the byte via
context +0 for zero. The zero arm updates the first 296-byte record and
the nonzero arm updates the second. The selected record receives tag 1
and the 16 bytes addressed through context +8 before conversion. Both
copies load a direction byte via +16 and pass metadata, token and size
via +24/+32/+40 to the call through 0x64e4ed8.

| Operation | First input | Second input |
| --- | --- | --- |
| Conversion call | 0x46deddf | 0x46ded6f |
| First word store | 0x46def0c | 0x46dee35 |
| Unsigned multiply | 0x46def16 | 0x46dee40 |
| Second word store | 0x46df081 | 0x46deff2 |

The RAX tag must equal 1. Otherwise the error byte is 11 and neither
word has been written. A nonzero direction subtracts the returned RDX
from word zero. Borrow skips the store. The other direction adds.
Only then does the code multiply the value reached via +48 by the size.
SETO detects a nonzero high half. SETA compares the low half with
0x7ffffffffffffffe. Either failure returns error byte 12 without undoing
the first store. For a valid product the second word is debited only
when the original side byte equals 1. Borrow again skips the write.
Addition overflow on either word calls through 0x64e4ea8 to 0x4524e40
with EDI zero and the Location at 0x6487460 (qtys/mod.rs 835:1).
After a normal return the repeated addition clamps to u64::MAX on carry.

## Reconstruction and comparison

The model assumes two valid sides, singly owned records and disjoint
balance storage. Field names, units, the last pointer's type and the
report signature remain inferred. [tests.rs](tests.rs) counts reports
only in test builds. Cases include both sides, exact debit, insufficient
funds, saturation, zero, invalid exponent, conversion overflow, the last
accepted product, i64::MAX and a wide product whose low half is zero.

[verify.py](verify.py) uses the [record](../RE-004-spot-record-115/README.md)
and product readers to check the six protected call ranges, three cleanup
calls, caller edges, Location and GOT bindings. [records.json](records.json)
retains both extents and hashes, compiler bytes, object RELA and exception
metadata. Each external reference uses a four-byte field and addend -4.
PC32 addresses the inferred corresponding Location, GOTPCREL the target
slot and PLT32 the direct destination. Source Location strings differ.
The two indirect calls through RBX share the loaded memcpy pointer.

* 0x3c4b1a0..0x3c4b274 gives 196/212 raw, 212/212 after four placements.
  CFI differs by four padding nops. The token stride is 344, size and
  wei decimals are at +72 and +73. Using an inline and_then chain gave
  219 bytes. Isolating the optional factor as in the
  [earlier helper model](../RE-004-node115-stream-e1-byte-matches/lib.rs)
  recovers the overflow branch. A missing token and invalid scale reach
  unwrap_failed. Only the final multiply can return None.
* 0x46e9fc0..0x46ea01f gives 87/95 raw, 95/95 after two placements and
  matching CFI. Both helpers have matching CIE and no LSDA. Shifting
  either base by one fails. All 307 single-byte low-bit mutations fail
  the placed comparison.
* The map is 1,200 bytes against 1,201. There is no aligned-byte score.
  For diagnostics only, both full disassemblies have 267 instructions.
  Resolve RIP operands, express branch destinations by instruction index
  and compare in order. All 23 relocation destinations correspond and
  flipping the low bit of each target displacement breaks that comparison.
  The 29 differing instructions include R12/R13 allocation, snapshot
  ordering and scheduling of the second word load. At indices 54–55
  the rebuild stores directly then jumps to 88. The target moves to
  RAX then jumps to the shared store at 87. CIE agrees, CFI offsets and
  LSDA bytes differ. No register or control-flow differences are masked
  for credit.

The exception tables agree when expressed by instruction index. The nine
call-site ranges have the same boundaries and actions. The six protected
ranges route to cleanup indices 252 and 256. Changing the first protected
range to use the other valid landing pad fails the check. The CFI advance
from +17 is 936 bytes in the rebuild and 937 in the target. Both reach
instruction 209 after restoring the stack pointer. The object also has
four extra trailing DW_CFA_nop bytes. This comparison establishes routing,
leaving byte identity open.

The report implementation, allocation internals, dynamic memcpy and
unwind bindings, complete caller semantics and integrated linkage remain
open. No explicit vtable dispatch appears in the map. Next isolate the
first debit join by varying the boundary between the checked subtraction
and the shared balance assignment.
