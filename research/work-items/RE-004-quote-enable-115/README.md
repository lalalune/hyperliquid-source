# RE-004 #3908 · Quote token eligibility and the flag write

Assets call path on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `c7571fdad16640f50c6e88390b66b28d0e509279`.
The [assets inventory](../RE-004-node115-assets-mapped-inventory/inventory.tsv)
left 0x3c497c0 uncompared. The [map study](../RE-001-node115-alt-l1map-insert/README.md)
left 0x3cd8900 unmatched. Two complete FDEs studied here, zero raw matches,
one relocation-qualified foundation helper and one unmatched assets caller.
No gate change.

## Reproduce

From the repository root with the target materialized, Rust 1.95.0
(LLVM 22.1.2), Python 3.12.3, pyelftools 0.33 and offline Cargo inputs

```sh
p=research/work-items/RE-004-quote-enable-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3c497c0 --stop-address=0x3c49dee "$elf"
objdump -d -Mintel --start-address=0x3cd8900 --stop-address=0x3cd8d2c "$elf"
objdump -d -Mintel --start-address=0x3f19b30 --stop-address=0x3f19c18 "$elf"
```

The initial capture used `bash "$p/replay.sh" --generate`. Normal replay
checks both ThinLTO builds against the archived bytes and JSON. The script
uses locked schedule-request and wire-asset harnesses for node115-base and
tikv-jemallocator. It patches a temporary copy of the repository's MIT
map implementation and leaves shared source untouched. Only Rust tests run.
[offline.log](offline.log) retains the comparison output and omits Cargo warning
details. No target execution.

## Observations

All code ranges are half-open ELF VAs with file offset VA minus 4096.
[census.json](census.json) gives the source and target unwind records,
target bytes, xrefs, data bindings and exact object relocation lists.

* Three calls at 0x2c5314b, 0x55c3a9b and 0x55c42bb use the RELATIVE slot
  0x64e7cc8 for [0x3c497c0,0x3c49dee). All copy 8+4 bytes from R14+96
  to a stack temporary in RCX, pass R14+144 in RSI, R15 in RDX and one
  byte in R8. All check the output word for 418.
* The callee checks the index against metadata+40. Its panic locations
  resolve to l1/src/spot_meta.rs at 119:33 and 590:25. It requires
  byte 73 of the 344-byte token to equal 8 and searches linked indices
  from offsets 88 and 96 for a 32-byte spot with zero at +8. Failure
  writes 257. Invalid indices panic only if visited. A nonzero qword at
  token+280 selects the 44-byte fee error at 0x7bc21f. A set byte in
  metadata+744 without the override selects the 23-byte error at 0x7bc208.
  Both strings use tag 238.
* The E8 at 0x3c499aa passes the flag map, index and zero to
  [0x3cd8900,0x3cd8d2c). Its panic descriptor at 0x647dc88 resolves to
  base/src/l1_map/entry.rs at 64:17. The helper demotes trees below
  32 rows and promotes a ring on a miss at 64 or more. It overwrites
  an occupied byte or inserts a new row. The read path at
  [0x3c4a8c0](../RE-004-token-flag-115/README.md) treats a present,
  clear flag as enabled.
* The caller then uses the map at +712. At 0x3c49d57 it calls
  0x3f19b30. There an occupied tree returns an existing address with
  stride 12. A vacant ring copies a qword and dword from the input
  before calling 0x454c060. The caller writes 418 on success.

## Implementation and comparison

The Rust model interprets the checked fields as wei decimals, linked spots,
quote index and deployer fee. The 12-byte value is consistent with a time
sample retained on repeat enable. Its exact type remains inferred. Unused
fields and error range endpoints model layout only.

Returning the displaced byte through Option gave 1087 bytes in a trial.
Assigning through the occupied entry and ignoring the vacant insertion
result gives 1068. [bodies.bin](bodies.bin) contains that unplaced section.
1020 bytes agree raw and all 1016 outside 13 four-byte operands agree.
The comparator places PC32, PLT32 and GOTPCREL using S + A - P, checks
all bytes, and rejects six opcode changes and one change per operand.
Destinations are target-derived. The panic message matches in both inputs.
The local panic descriptor differs. CFI instructions match excluding trailing
DW_CFA_nop padding and the LSDA agrees. No other equal-length indexed text
FDE matches under this mask. The foundation window node115-foundation-byte-put-3cd8900
landed in 697356fd99. This independent caller-side comparison adds no
second registration.

The outer comparison retains both full bodies (1549 source, 1582 target).
Through +0x3bc, placing seven operands leaves four branch displacement bytes
at +0x1c, +0x7e, +0x3a4 and +0x3a5. The target has short branches at
+0x3bf and +0x3c9 and inlines the map variant test after 0x387ca60,
calling 0x3935f50 for tree destruction. The build calls whole-map drop
glue. A separate map crate also gave 1549. CFI instructions agree but
range and exception table differ. No aligned credit for this caller.

Two ring searches (0x4551b00 and 0x4556d70) match raw. The symbol-linked
collection helpers at 0x3daa110 and 0x3dad670 and vacant insert at
0x3706800 agree outside their own recorded relocation fields. These
support checks receive no additional credit. Their inner operands,
remaining allocator and tree helpers, full caller set, descriptor and
vtable identities, integrated linking and the assets denominator remain
open. Next isolate how promotion cleanup is inlined without also inlining
the tree destructor. Tests cover error precedence, malformed indices,
short circuiting, map thresholds and preserving the first value.
