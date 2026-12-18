# RE-001 #3906 foundation — two more L1Map insert layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 7e29c4e700. Can the shared occupied borrow reproduce the
bytewise four-byte key case and a begin-block map with four vectors?
Two relocation-qualified windows, 2,723 bytes, 2,574 raw equal. No gate change.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33, binutils and rustc 1.95.0. Use fresh directories.

```sh
p=research/work-items/RE-001-foundation-insert-2dc83f0
for n in 1 2; do
    bash "$p/build.sh" work/vec$n
    bash "$p/build.sh" work/ctrl$n negative
done
python3 "$p/census.py" work/vec1 work/vec2 >work/vec.log
python3 "$p/census.py" work/ctrl1 work/ctrl2 --negative >work/ctrl.log
cmp "$p/qualified.log" work/vec.log
cmp "$p/negative.log" work/ctrl.log
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2dbdf80 --stop-address=0x2dbe479 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2dc83f0 --stop-address=0x2dc899a artifacts/node/115/hl-node
```

Build flags are in build.sh. This static std-only probe uses the MIT
map modules in RE-001-node115-foundation-l1map-insert-calls, allocator
from RE-001-foundation-entry-2dba5e0 and borrow.py from
RE-001-foundation-insert-2dc2a60. The comparator adapts that packet's
ELF extraction and uses RE-008-node115-l1map-entry-layouts for imports
and direct caller searches. The link permits unresolved allocator
references to drive ThinLTO. Never run the outputs. Only saved object
code enters bodies.bin. To regenerate the packet use the positive census
command with `--write`, register.py with `--write` and `make catalogue`.

## Evidence and inference

* ELF VA [0x2dbdf80,0x2dbe479), .text FDE 0x11a4c58. The direct calls
  at 0x2adf7a2 and 0x2cc8b63 decode from 0x2adce40 and 0x2cc1120.
  At +0x256 the key occupies four bytes, followed at row offset 8 by
  three 16-byte copies. The tree loop byte-swaps both dwords at +0x3c6
  before unsigned comparison. On insertion +0x489 writes qword 2 to the
  result. A [u8; 4] key and 48-byte two-variant enum with a u64 tag
  reproduce this path, including the 56-byte stride.
* ELF VA [0x2dc83f0,0x2dc899a), .text FDE 0x11a5674. Call 0x2be7161
  decodes from 0x2bdf8f0. At +0x278 the tree compares an unsigned qword
  key, stepping through 104-byte values (+0x25f). The ring uses 112-byte
  rows (+0x4b1). The MIT nested model from RE-010-i3919-exchange-begin-block-drops-wave2
  has three vectors of 16-byte elements and a qword, followed by a vector
  of Strings. Both 189-byte value drops match outside five verified
  sdallocx fields each. Three cleanup calls bind to 0x2e02b20 and the
  fourth to 0x243a410.
* Both inserts reference the ring index diagnostic and Location
  0x642faf0 for base/src/l1_map/entry.rs at line 64 column 17. The
  compiler reproduction and those references support foundation ownership.
  The begin-block caller and the existing exchange drop keep their own
  scope. The layouts are witnesses. Nominal types, payload meanings,
  other callers through pointers and original source structure remain open.

## Comparison and controls

Two builds per mode. The default borrows an occupied entry in each
vacant arm and checks it once with get_mut. The negative keeps
insert_entry(value).into_mut(). Both logs include versions, input and
body hashes, direct call bytes and unwind records. qualified.log gives
the object RELAs, symbols, decoded destinations and helper comparisons.

| Start | Raw / full FUNC | Fields | Equal outside fields | Negative length |
| --- | --- | --- | --- | --- |
| 0x2dbdf80 | 1221 / 1273 | 13 | 1221 / 1221 | 1270 |
| 0x2dc83f0 | 1353 / 1450 | 25 | 1350 / 1350 | 1462 |

Only actual four-byte PC32, PLT32 and GOTPCREL fields with addend -4
are excluded. Each destination is checked. Shortening, extension and
a low-bit flip at every byte all fail. Both negative extents fail.
LSDA bytes agree in the positives. CIE equality excludes the personality
pointer. FDE equality covers the range, augmentation length and CFI
without trailing zero padding. Link fields, record sizes and global
unwind identities remain open.

The ring searches 0x24cc5b0 and 0x24c8160 are raw equal (372 and
283 bytes). No helper credit. Unequal lengths (target / compiled)
remain at 0x2440ab0 (938 / 958), 0x23aefe0 (413 / 412), 0x24bf460
(265 / 264), 0x2352840 (880 / 789), 0x23afcc0 (408 / 422) and 0x24bf1e0
(314 / 313). No vtable operand identified. Recursive bindings, data,
linker layout, runtime behavior and complete ELF identity remain open.
Next isolate the common one-byte difference in the ring insertion helpers.
