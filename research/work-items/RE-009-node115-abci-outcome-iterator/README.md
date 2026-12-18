# RE-009 #3923 · Outcome iterator cleanup on the apply_block unwind path

abci, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 42f46792e2d49e2dabc01c1bbab27d7f56f91bf9. Which side of
the partial collection is destroyed by the first call at 0x236f2f4?

## Evidence

ELF VAs throughout. At 0x2d242de the block worker calls the complete FDE
[0x236eaa0,0x236f453). The caller sets up a zero counter at +0x48
and a pointer at +0x50 in the input at rsp+0x2d8. The collector copies
88 bytes at 0x236ee61..0x236ee9b into rsp+0x10. The unwind sequence
at 0x236f2ef passes that address to 0x2308440, then rsp+0x68 to
the output vector cleanup 0x2303a90. This identifies the first as
destruction of the remaining input.

- [0x2308440,0x2308547), FDE 0x10f3ad8. Tag 2 at +0 selects
  0x24feb30 on +8. The zero-capacity branch skips deallocation.
  Otherwise the tail at 0x2308486 releases capacity times 64 bytes.
- The other path calls 0x244c950 twice in the loop structure, stopping
  on the null node pointer. Each result indexes a 56-byte value at
  node+0x60. Capacity, pointer and length of the inner vector lie at
  +0x80, +0x88 and +0x90 relative to the scaled node base. The count
  controls calls to 0x230f410, advancing 64 bytes per item. Zero
  length skips the item loop and still releases any allocation.
- The deallocation slot 0x64df4a0 resolves to 0x635de30. Both unwrap
  sites of dying_next refer to alloc's btree/navigate.rs, lines 600
  and 198. The verifier compares the full source path, line and column.

## Implementation and comparison

rows.rs adds an owning iterator to the earlier MIT
[conversion probe](../RE-009-node115-abci-outcome-map-conversions/probe/first.rs).
The generated input in the temporary directory retains its real L1Map
module, allocation adapter and non-unwinding external item boundary.
The capture models pointer size only. Enumerate followed by projection
of the value is inferred from the checked counter increments at 0x236ecad
and 0x236f035 and the output writes at 0x236ee29. Drop code cannot
prove a unique adapter chain or identify the captured reference.

Two builds agree. One new dependency window qualifies with 236/263 raw,
231/231 outside eight four-byte PLT32 and GOTPCREL operands with addend
-4. The same objects contain the exact referenced ring destructor
(321/337 raw) and BTreeMap dying_next (906/938 raw). Their only further
mask type is four-byte PC32 for compiler Locations. Every operand is placed
and the resulting three whole functions match. The two helpers already have
coverage. The mapped iterator cleanup also matches the FDE instructions
excluding trailing zero padding and the 16-byte exception table.
[Raw log](offline.log) and [records](compiled.json) retain unplaced
compiler bytes, addresses, hashes, field vectors and controls. body.bin
contains the single new unplaced STT_FUNC.

Of 189 same-length FDEs only 0x2308440 and 0x5b1b650 match the shape.
The latter has different item, ring and tree bindings. It gets no credit.
The comparator rejects an opcode change, each shifted field and a
same-length Rust build with a 56-byte item (225/231). The outer consumer
compiles to 2,552 B against 2,483 B and stays unmatched.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 (59807616e,
LLVM 22.1.2). Direct rustc object builds only. No captured executable or
probe is run. The script reuses the pending-receipts packet's checked
object extractor, placement and frame verifier.

```sh
D=research/work-items/RE-009-node115-abci-outcome-iterator
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/verify.py" --target artifacts/node/115/hl-node >work/replay17b.log
cmp "$D/offline.log" work/replay17b.log
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Limits

The opaque item release binds only its call edge. Full item identity,
allocator and unwind runtime, helper CIE/LSDA identity, whole-program
layout and the consumer's capture semantics remain open. No gate
change. Next separate the collector from consume and vary the iterator
crate boundary to retain the unwind calls in 0x236eaa0.
