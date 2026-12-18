# RE-001 #3906 · ReferenceOracle ktm JSON sequence visitor

Foundation, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline cd48e6e269. Can the generic map reader and its two
different 44-byte cleanup paths be reproduced from a typed Rust probe?

## Evidence

[trackers.py](trackers.py) reads the authenticated ELF statically. Addresses
are ELF VAs, ends exclusive. The parent at 0x1f053d0 references
`ktmutlrocstruct ReferenceOracle with 4 elements` twice at 0x1f05d05 and
0x1f06d25. Calls at 0x1f059af and 0x1f05ad0 reach 0x2d79780. Its call at
0x2d79871 reaches the entire FDE **[0x27f7890, 0x27f7b83)**. At 0x27f7944
the visitor calls 0x1ddc950. This tuple reader calls 0x262c5c0 for the key
at 0x1ddca6b and 0x1e9c640 for the value at 0x1ddcb92. The latter's
duplicate-field paths reference the single-byte labels v, m and b.

At 0x27f7a29 the cleanup loop advances by 72 bytes. NEG at 0x27f7a39
sets overflow only for the high-bit-only word. JO takes this case to
0x27f7a20 and the tree drop at 0x2470ac0. JAE takes zero to the next row.
Otherwise 0x27f7a44 scales capacity by 16 then three for a sized free.
The outer release at 0x27f7a61 scales by eight then nine. Both go through
0x64df4a0. The builder call goes to 0x2d9f270 and the error arm loads
`duplicate key` from 0x5f7454.

## Implementation and comparison

The [probe](src/lib.rs) combines the MIT wave 5 SmallMap implementation
with RE-008 ReferenceOracleKey and MedianStreamTracker of Px. The 72-byte
pair and nested 48-byte rows fit this model. The field attribution to ktm
is inferred from the parent, enum key reader, value labels and drop layout.
The transparent Entry wrapper and exact compiler partition are experimental.
An exploratory seven-unit build with the same wrapper produced 739 bytes.
Five units reproduce the 755-byte visitor, including the two cleanup branches.

Two clean builds agree on [bodies.bin](bodies.bin). One relocation-qualified
visitor, zero raw-equal functions. 689/755 bytes agree raw and 687/687 agree
outside 17 four-byte PC32, PLT32 and GOTPCREL displacements with addend -4.
[census.json](census.json) retains source and target hashes, all differences,
field offsets, symbols, linked destinations, CFI and 64 matching LSDA bytes.
The checks reject either one-byte shift, mutations to entry, stride, overflow
branch and final call, and all 17 individually redirected displacements.
Each redirection passes the masked check and fails the destination check.

[offline.log](offline.log) also records complete comparisons of the tuple
reader, key reader, three JSON helpers, grow through 0x64e6988, vector drop,
both row drops and the tuple formatter. The two row drops at 0x2306500 and
0x277cc50 have equal lengths and both use the same tree and free destinations.
The branches differ and exchanging them fails. Vector cleanup at 0x277dc20
selects the first. Three tuple reader references select the same table at
0x6421298. Its slot +24 resolves to 0x26a13d0, matching the object method
for `a tuple of size 2`. The key reader at 0x262c5c0 has four extra target
DW_CFA_nop bytes. Its other CFI bytes and LSDA agree. No helper is registered.

Open comparisons, with source and target lengths in bytes, include the
builder (483/478), custom error (110/123), peek_error (207/102), tracker
reader (3789/4090) and tree drop (845/845 with 14 differences outside
relocations). Full downstream calls, data, vtables, CIE and link placement
remain open. This establishes neither the complete map codec nor ELF identity.
No gate changes. Next compare tree drain inlining at 0x2470ac0 across
the validator and reference oracle readers.

## Reproduce

From repository root on Linux x86-64 with cached locked dependencies.
[check.sh](check.sh) logs versions and builds twice with rustc 1.95.0,
ThinLTO, overflow checks, v0 mangling and saved objects. No probe or
captured binary is executed.

```sh
p=research/work-items/RE-001-node115-oracle-trackers-27f7890
bash "$p/check.sh" >work/oracle-trackers.log
cmp work/oracle-trackers.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x27f7890 --stop-address=0x27f7b83 artifacts/node/115/hl-node
```
