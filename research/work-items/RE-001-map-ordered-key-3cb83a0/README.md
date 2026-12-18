# RE-001 #3906 · Which fields are compared in two L1Map key layouts?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 893f613c46. Static only. No gate change.

## Evidence

| ELF VA | Exclusive FDE end | Row bytes | Raw equal | Equal outside fields | LSDA bytes |
|---|---|---:|---:|---:|---:|
| 0x3cb83a0 | 0x3cb8572 | 48 | 441/466 | 438/438 | 28 |
| 0x3cba470 | 0x3cba652 | 104 | 439/482 | 434/434 | 52 |

At 0x3cb83cd the pointer starts 56 bytes past the first row. The
duplicate scan compares 16 bytes and four more starting at row offset
eight (0x3cb83f0..0x3cb8419), then compares the preceding qwords at
0x3cb841b and 0x3cb841f. At 0x3cba4c0 the same scan uses a stride of 104.
The duplicate branch at 0x3cba508 calls 0x3da77d0 before freeing the
vector. That routine adds 72 to the base at 0x3da77ee and advances by
104 at 0x3da7863. This constrains the offset of a field requiring drop.
The data layout is consistent with a key stored as a qword followed
by 20 bytes and compared for equality in the opposite order.

## Implementation and comparison

[ordered.rs](ordered.rs) models the physical layout and explicit
equality order. The serde input type is a hypothesis.
[models.rs](models.rs) checks field offsets and strides at compile time.
As in the [bulk packet](../RE-001-map-bulk-drop-3cb2d50/README.md),
[build.sh](build.sh) uses the pinned SmallMap workspace with a fixed-size
adjacent scan in the temporary copy. The sort and 64/65 deque/tree split
are inherited from that implementation. Rustc 1.95.0, ThinLTO, opt-level
3, overflow checks and 16 codegen units. No probe or captured ELF runs.

Two clean builds give identical [compiler bytes](bodies.bin) and
[census records](census.json). Two relocation-qualified functions, zero
whole raw matches. Of 948 bytes, 880 agree raw and 872/872 agree outside
19 four-byte PLT32 or GOTPCREL fields. The [replay](census.py) checks
ten call sites, all operand destinations including GOT slots, CFI and
exception bytes. Only CIE delta, start and LSDA pointer are omitted
from the FDE comparison. It rejects each shifted operand, every tested
unmasked one-bit change and both one-byte extent changes.

The plain tuple in m_148 gives the same 466-byte extent but differs at
+0x2f, where #115 has 0x4e and the control has 0x44. The 482-byte twin
at 0x3cbbb20 also matches outside relocations but calls a different
vector drop at 0x3da3970 and a different tree collector. Its bindings
are recorded as a control. It receives no window or byte credit here.

## Ordering check through the constructor calls

The constructor relocation at +377 in each object selects the insertion
sort for the SmallMap closure. The replay follows that symbol explicitly.
The build also contains identical sort bytes for a B-tree closure.
The direct targets 0x4372d90 and 0x4372600 match the two selected helpers
over 352/356 and 472/476 bytes raw. The four remaining bytes in each are
a GOTPCREL displacement to 0x64dfb50, a GLOB_DAT import of `memcmp`.
These are callee checks only. Neither helper receives a registration.

At 0x4372e3a and 0x43726c5 the two input pointers address offset eight in
adjacent rows. Both calls compare 20 bytes. The unsigned comparisons
at 0x4372e4e and 0x43726d9 set the less-than result for the leading
qword. The conditional moves at 0x4372e5c and 0x43726e7 replace that
result with the sign of the byte comparison when it is nonzero.
Thus the short sort orders the 20 bytes first and breaks ties using the
unsigned qword. This leaves the long sort and the original types open.

## Reproduce

From repository root, Linux x86-64, fresh build directories.
[Offline log](offline.log) includes versions and build warnings.

```sh
p=research/work-items/RE-001-map-ordered-key-3cb83a0
mkdir -p work
bash "$p/build.sh" i8a
bash "$p/build.sh" i8b
python3 -B "$p/census.py" work/i8a work/i8b
objdump -d -Mintel --start-address=0x3cb83a0 --stop-address=0x3cb8572 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3cba470 --stop-address=0x3cba652 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3da77d0 --stop-address=0x3da78a0 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4372600 --stop-address=0x43727dc artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4372d90 --stop-address=0x4372ef4 artifacts/node/115/hl-node
readelf -rW artifacts/node/115/hl-node | grep 64dfb50
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use `--write` to regenerate the retained outputs. To register from the
prior tree, stage this packet and run `python3 -B "$p/register.py"`
then `make catalogue`.

## Limits

No literal or vtable operands occur in these two bodies. Other callees,
original field types, CIE/personality and whole-ELF placement remain
open. Next check whether the long sort via 0x64e8590 uses the same
ordering as the short path. The helper checks omit exception metadata.
