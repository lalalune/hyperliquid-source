# RE-009 • Which resources does a failed database route release?

Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. This extends the
[return layout](../RE-009-node115-db-router-construction/README.md).
It keeps that experiment and its negative results intact.

## Observed

The FDEs at 0x3d4c7c0, 0x3d4cbe0, 0x3d4d000, 0x57c58d0, 0x57c5cf0
and 0x57c6110 each span 1,056 bytes. The first points to the language
specific data area (LSDA) at 0x305248. All six have the same 68 bytes
there, including ten call-site ranges. Offsets below are relative to
each constructor. Names describe the inferred role of the instructions.

| Calls | Pad | Cleanup before resuming |
| --- | --- | --- |
| +0x236 format, +0x344 config Once | +0x3c2 | Drop table, check tree flag |
| +0x253 daily, +0x266 hourly | +0x3c7 | Free nonempty format buffer, drop table, check tree flag |
| +0x3a8 missing shard | +0x3ee | Free two-byte prefix, check tree flag |
| +0x3ba allocation failure | +0x3e9 | Check tree flag |
| +0x3e2 table drop, +0x3fb prefix release, +0x40d tree drop | +0x41a | Action 1 reaches panic in cleanup |

The other calls and gaps are explicit in `PADS`. In particular +0x3d7
is outside the call-site ranges. A zero landing pad differs from an
uncovered call. The table alone cannot show that a callee actually unwinds.

At +0x56 the newly constructed tree has discriminant one and a zero
cleanup flag at rsp+12. The other arms write one to the low byte at
+0xcc or +0x305 and clear the discriminant. Only that low byte is tested
at +0x401. A zero reaches +0x40d with the tree payload at rsp+64.
The destructor operands select entry strides 48, 36, 72, 48, 32, 48.
The Rust arrays witness those sizes. Actual key and value types remain open.

## Rebuild and limits

Run `bash research/work-items/RE-009-node115-router-unwind-flags/check.sh`
from the repository root with the locked dependencies cached. Only the
local reconstruction runs. The [log](validation.txt) covers two Cargo
target directories. Each runs six synthetic profiles, four strides and
29 kinds. Each also checks 696 missing-key panics and 24 duplicate daily
registrations, including reference counts after unwind and re-registration.
Allocation failure, double panic and config failure were analyzed statically.

The separate profile lookup allows ThinLTO to introduce the config read
after initial optimization. Earlier inlining kept a word-sized cleanup
test. Changing register allocation and inlining options alone failed to
reproduce the target. The current builds have the same single-byte test
and the same call-to-pad mapping, including two bytes of growth in the
range starting at +0x26c. The verifier checks all 37 operand sites,
both prefix arrays, Once layout, panic and formatting data, branch
destinations and helper extents. It rejects one low-bit mutation at
every LSDA byte, 39 target operand/opcode mutations per router and nine
Rust instruction changes per comparison.

[Raw comparisons](records.json) preserve the unlinked Rust bytes, relocation
symbols and addends, original target bytes and FDEs, and both exception
tables. The Rust body is 1,058 bytes. At +0xcc it clears eax before using
cl for the flag. At +0x15d it swaps the conditional and unconditional
successors. At +0x30e it clears eax locally and jumps to +0xd4, while
the target branches back to the clear at +0xd2. Aligning that insertion
for diagnosis leaves 19 differing bytes outside the four-byte relocation
fields, including eight displacement bytes. The source location is
main.rs 92:24 versus db/src/db_hub.rs 51:18. Vtable implementations,
writer bodies, runtime behavior of the captured node and whole-ELF identity
remain unverified. No windows or progress credit are requested.
