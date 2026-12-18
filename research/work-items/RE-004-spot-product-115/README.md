# RE-004 #3908 · Two-record assembly and product bound

Assets, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository baseline c950e84a5c. Static ELF comparison. Two new assets
windows, neither raw-equal. No acceptance gate requested.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2,
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33

```sh
p=research/work-items/RE-004-spot-product-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d19aa0 --stop-address=0x3d1a065 "$elf"
objdump -d -Mintel --start-address=0x449bbc0 --stop-address=0x449bd41 "$elf"
objdump -d -Mintel --start-address=0x46e0fe0 --stop-address=0x46e1116 "$elf"
readelf -Wr "$elf" | grep 64df508
```

The initial run used `bash "$p/replay.sh" --write`. [offline.log](offline.log)
is stdout only. The driver uses the locked RE-004 b19 allocator build,
two ThinLTO compilations of [product.rs](product.rs) with four codegen
units and overflow checks, and a separate Rust test binary. No captured
code executes. [verify.py](verify.py) uses the repository's RE-010 object
and unwind readers via RE-001-i3925-vaults-error-drop.

## Observations

All addresses are ELF VAs. The 1,477-byte caller 0x3d19aa0 references
[spot_meta.rs at 590:25](../RE-001-node115-loc-edge-3d1a021/README.md).
Its calls at 0x3d19df0 and 0x3d19e00 pass the output of 0x46decb0
to 0x46e0fe0. That function tests two tags 296 bytes apart against 2.
For two successes it copies two 296-byte records into a 592-byte pair.
On failure it forwards byte +8 from the first failed record, preferring
the left on two failures. It releases any successful peer's buffers.

At 0x3d19fcf the caller passes the pair on the stack to 0x449bbc0.
At +0x1f the helper multiplies R8 (copied into R12) by R9 unsigned.
SETO records a nonzero high half. SETA compares the low half with
0x7ffffffffffffffe. Either failure writes tag 2 and drops both inputs.
The caller converts this to byte 0x11 at +8 and tag 3 at 0x3d19fe2..0x3d19fee.
On success the helper moves the 592 bytes to the output, writes R8, RSI,
R9, product and zero at +592 through +624, copies 12 bytes from RDX at
+632, then stores CL at +644. Register names refer to entry values.

## Reconstruction and controls

The model uses two optional buffers of 32-byte elements per record.
One is nested inside an optional two-way enum. Rust lays out the
nested field at +56 and the other buffer at +192, with the latter
dropped first. A trial declaring the two fields directly in memory
order with C representation and a nested struct produced 368 bytes for
the product check with the wrong release order. The grouped Rust fields
and optional enum give both target layouts without a custom destructor.

| FDE (end exclusive) | Raw equal | Outside RELA | Placed |
| --- | ---: | ---: | ---: |
| 0x46e0fe0..0x46e1116 | 298/310 | 298/298 | 310/310 |
| 0x449bbc0..0x449bd41 | 365/385 | 365/365 | 385/385 |

[records.json](records.json) gives the original compiler bytes, hashes,
FDE addresses, CIE/CFI bytes, raw differences and every relocation.
[bodies.bin](bodies.bin) concatenates those object bodies in table order.
Only four bytes at each GOTPCREL field with addend -4 are excluded from
the unplaced comparison. All eight are placed by symbol against 0x64df4a0
(relative to 0x635de30) or 0x64df508 (memcpy GLOB_DAT). CIE and CFI
match exactly, with no LSDA. Each of 695 single-byte low-bit mutations
fails the qualified or placed check. Tests cover both errors, order,
layout, zero, last accepted product, first rejection, high bit and
overflow with low half zero against a widened product.

## Limits

The allocation follows the spot caller and its metadata Location.
The model does not identify original field names, units, padding, the
12-byte type, the domain of CL, or all possible tags. It assumes valid
owned records. No vtable call appears in either helper. The allocator,
runtime memcpy binding, full caller, other copies and whole ELF remain
outside this comparison. Next recover how 0x46decb0 constructs each
record and chooses the error byte.
