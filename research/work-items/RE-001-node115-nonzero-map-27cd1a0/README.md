# RE-001 #3906 · What occupies the four-byte field at 0x27cd1a0?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base d9b6bf8ebf. Static comparison of the MessagePack map arm
of the reader at 0x1ac1c40.

## Evidence

[nonzero.py](nonzero.py) checks ELF virtual addresses and reads
.eh_frame. The call at 0x17d5177 reaches 0x1ac1c40. Its call at
0x1ac1d75 reaches the complete [0x27cd1a0, 0x27cd4e6) visitor.
The allocation cap at 0x27cd1ba is 32768 rows, or 1 MiB divided by
32. At 0x27cd228 the index is shifted by five. The store at
0x27cd23a writes four bytes at row offset 24.

The address loaded at 0x27cd20f is 0x5f174d. The two name lengths at
0x27cd265 and 0x27cd2b0 are both 11. Only `Unvalidated` is consumed.
The adjacent BridgeEpoch text does not identify this reader. The
object's label definition is resolved across codegen units. The key
reader at 0x17cdd10 calls 0x1b8ddb0, which matches the 1860-byte
StringVisitor specialization outside fields.

The call at 0x27cd2be reaches 0x17c1880, which calls 0x17f9370 at
0x17c1b26. The signed byte path at 0x17f93b3 sign extends the byte.
At 0x17f93c6 TEST and JLE reject nonpositive values. Positive values
are written as a dword with success byte 9. The diagnostic path loads
vtable 0x6436110 at 0x17f943b. Its relocated +24 entry is 0x26a1680.
That formatter loads `a nonzero u32` at 0x9451ad. The source formatter
also resolves to this 13-byte literal through a serde_core object.

## Implementation and comparison

[The probe](src/lib.rs) uses the repository's MIT SmallMap and
Unvalidated types. A string key and NonZeroU32 value explain both
the layout and the two deeper observations. During exploration
substituting u32, i32 or char for NonZeroU32 also matched the outer
visitor. The rejection branch and formatter distinguish the value.
Other numeric markers, domain type aliases and the enclosing record
are not established.

There is a concrete ambiguity in the existing sibling labels. Calls
at 0x1ac1e23 and 0x1ac2138 select 0x27d5c00 and 0x27db6d0. Both are
registered via RE-008-alt-global-votes with String and KeywordHint.
The new pair reproduces those 630- and 640-byte visitors too. They
are controls with no additional credit. The evidence here concerns
the map arm and leaves those registrations untouched.

Two clean ThinLTO builds reproduced [the object body](bodies.bin)
and [census.json](census.json). One FDE, zero raw-equal functions,
772/838 equal bytes raw and 770/770 outside 17 four-byte PC32, PLT32
and GOTPCREL fields, all with addend -4. Each destination is checked.
CFI and the 28 LSDA bytes match. Six mutations cover entry, cap,
stride, value offset and both name lengths. Redirecting any one of the
17 fields passes masking and fails the destination check.

[offline.log](offline.log) records separate results for both siblings,
the string reader, the 120-byte vector cleanup and 25-byte formatter.
Three immediate callees still differ in length, with source/target
579/697 at 0x17cdd10, 747/759 at 0x17c1880 and 457/424 at 0x2da4e70.
Next isolate the newtype dispatch difference at 0x17c1880. No helper
credit, complete vtable claim, CIE comparison, final link, whole ELF
identity or gate change.

## Reproduce

From the repository root on Linux x86-64 with the dependencies cached,
use the locked offline rustc 1.95.0 builds below. Tool versions are
printed by the script. Neither executable is run.

```sh
p=research/work-items/RE-001-node115-nonzero-map-27cd1a0
bash "$p/check.sh" >work/nonzero-map.log
cmp work/nonzero-map.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
