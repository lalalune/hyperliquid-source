# RE-006 · #3915 · Level self-check at 0x518f240

**Orderbook, Linux x86-64 node #115.** The complete 1,515-byte function
matches outside eight compiler relocations. A separate placement using
operands from two other functions matches all 1,515 bytes. The new
[shard](../../byte-windows/ob-levelcheck.json) counts only the unplaced
object, one relocation-qualified window and zero raw-equal windows.
No component gate or whole-component denominator changes.

- Input `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source and reference base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
  [level.rs](level.rs) adapts the MIT
  [prior probe](../RE-006-node115-level-check-518f240/) and its iterator.
  It uses the standard library only. The allocator and map-removal roots
  from that probe are unnecessary here.
- [records.json](records.json) contains the exact digests, relocation
  records, caller sites, helper results, variant failures and unwind data.
  [body.bin](body.bin) is the whole unplaced Rust symbol. [offline.log](offline.log)
  retains the commands, results and relevant instructions.

## Reproduce

Run from the repository root with the pinned Rust toolchain and target
materialized. The check uses Python 3.12.3, Capstone 5.0.7, GNU ar 2.42
and rustc 1.95.0 (59807616e, LLVM and LLD 22.1.2) on Ubuntu 24.04.4
x86-64. Rustc builds the library and tests directly without Cargo or
external Rust dependencies. Two fresh temporary output directories
appear as `$OUT` in the log. Only the independently built tests run.
The captured ELF is read statically.

```sh
d=research/work-items/RE-006-i3915-levelcheck
python3 -B "$d"/compare.py
rustfmt +1.95.0 --edition 2024 --check "$d"/level.rs "$d"/cases.rs
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The default command verifies the retained files. To regenerate the body,
records and single shard use `python3 -B "$d"/compare.py --write`.

## Observations

All addresses are link-time ELF virtual addresses. The FDE at
`0x1327f68` spans `[0x518f240,0x518f82b)` in `.text`, file offset
`0x518e240`. The decoder consumes all 354 instructions and checks every
jump against the decoded boundaries. The calls at `0x58e86db`,
`0x58e887e`, `0x58e9b8b` and `0x58e9d2e` reach the entry from
the crossed-book pair. Those two callers are the scope of the call scan.

1. The level in RDI has a map at +0x50 and ring at +0x30. The map walks
   backwards over compact 24-byte rows or a B-tree. The slab in R8
   supplies its data pointer and length at +8 and +0x10. The index
   bounds and vacancy checks appear at `0x518f5f8..0x518f60c` and
   `0x518f6f7..0x518f70d`. For live slots, the ring scan compares
   the dword at +8 then the qword at +0 in 32-byte rows. At `0x518f744`
   and `0x518f74d` either an equal key or exhaustion rejoins the walk.
2. The second pass uses the independent cursor at +0x20/+0x28. It stops
   on absence, an index at or beyond the slab length, or slot tag 2.
   The slot stride is 0x110. The next link occupies +0x10/+0x18.
   `0x518f7c0` tests a signed qword at +0xb0 and `js` at `0x518f7c8`
   reaches the Result failure at `0x518f807`.
3. **Field correction.** The prior probe named +0xb0 size. The outer
   caller checks this field at `0x58e8235` and independently loads
   +0xe0 for accumulation at `0x58e824b`. The size writer at
   `0x5192094` updates +0xe0 and subsequently loads +0xb0.
   The [whole placement readback](../RE-006-node115-whole-match-call/replay.py)
   checks +0xb0 against the price key and adds +0xe0 to the size.
   The [crossed-book replay](../RE-006-node115-i3915-a/README.md)
   independently varied each field. The reconstruction therefore uses
   signed limit price at +0xb0 and unsigned size at +0xe0.

## Comparison and counterexamples

The old retained body was 1,499 bytes. In the current reconstruction
inlining the map iterator preserves `setne cl` and `mov bpl,cl` at
`0x518f266` and `0x518f273`. A cold hint on the conversion error puts
the Result panic before the two Option panics. The source file location
is deliberately arranged at line 32, column 54. Rustc remaps the packet
path to `l1/src/book` to reproduce the observed panic Location. These
are reconstruction choices. Multiple spellings produced the same text.

| Source choice | Bytes | Unequal bytes outside compiler relocations |
|---|---:|---:|
| Prior packet | 1,499 | Different extent |
| Remove iterator inline hint | 1,499 | Different extent |
| Remove conversion cold hint | 1,515 | 27 |
| Store Reverse in the key and keep the same sort order | 1,515 | 76 |
| [level.rs](level.rs) | 1,515 | 0 |

Two builds agree on the complete STT_FUNC section before and after
ThinLTO, including the RELA entries. Raw comparison gives 1,485/1,515.
The five PC32 and three GOTPCREL fields occupy 32 bytes. All 1,483
remaining bytes match, including jump distances and alignment. The linked
Rust test symbol also matches on all 1,483 bytes. The rlib unwind record
matches after resolving link pointers with `tools/unwind_compare_115.py`.
The post-ThinLTO FDE adds four trailing DW_CFA_nop bytes. The CIE,
personality, call frame instructions and LSDA otherwise agree. The LSDA
at `0x392ca8` includes the landing pad at function offset 1513.

### Conditional placement

The other FDEs `0x5192060` and `0x514e680` contain the following
references. The comparison decodes these independently of the subject
displacements and checks each Rust symbol or object against its proposed
destination. It uses each signed 32-bit relocation as `destination + A - P`
with A = −4 and P the field VA. For GOTPCREL the destination is the slot.
The resulting body matches the target SHA-256
`788e7db1972a3c7d73f9bb46444f92b99816cfd8642d82368f11f559b2e4af10`
without masks. This placement depends on #115 layout witnesses.

| Field offset | Witness instruction | Destination | Referent |
|---|---|---|---|
| 0x5ab | 0x51921ff | 0x91f9eb | 43-byte Result failure message |
| 0x5b2 | 0x5192206 | 0x64a35e0 | Debug vtable, +24 resolves to 0x51322d0 |
| 0x5b9 | 0x519220d | 0x64a3508 | l1/src/book/level.rs:32:54 |
| 0x5c9 | 0x519221e | 0x64df6a0 | Result unwrap failure at 0x1680c30 |
| 0x5d0 | 0x514e916 | 0x64a3730 | btree/navigate.rs:546:52 |
| 0x5d6 | 0x514e91d | 0x64df830 | Option unwrap failure at 0x1680c10 |
| 0x5df | 0x514e925 | 0x64a2b10 | btree/navigate.rs:166:35 |
| 0x5e5 | 0x514e92c | 0x64df830 | Option unwrap failure at 0x1680c10 |

The check follows the three Location path pointers, comparing full paths
and metadata, and verifies the zero-size, alignment-one vtable, its
Debug pointer and both GOT slots through dynamic RELATIVE relocations.
The same test build reproduces all non-relocation bytes and unwind
records of the 293-byte TryFromIntError formatter and the 82-byte Result
and 25-byte Option helpers. Their own relocation destinations remain
outside this comparison. The shard takes no helper or data credit.

With `rust-src` installed, the initial replay failed on the source path
at `0x64a3730`. The build now maps the toolchain source directory back to
its compiler commit path. Both installs produced the same complete body,
locations and inline comparisons. LLVM appended different numeric module
IDs to two anonymous symbols. Only these trailing `.llvm.<decimal>`
suffixes are omitted from the saved comparison after checking both raw
builds and resolving the references. The run log retains the original
names. No instruction, address or data bytes are changed by this step.

### Negative controls and limits

The unplaced comparison rejects a one-bit mutation at each of 1,483
unmasked positions. All 32 relocated positions remain masked here.
The placed check rejects all 1,515 single-position mutations. Dropping
each relocation separately, truncating the body, swapping the two B-tree
Locations or swapping the two panic helpers also fails.

Eight [Rust tests](cases.rs) pass per build. They cover absent and late
cursors, cut and vacant links, signed price bounds, unsigned maximum size,
wrapped rows, multi-level trees and ring misses. The cursor cut and vacant
cases reflect the earlier crossed-book traces. These tests run synthetic
Rust inputs only. The target body and its callers supply the independent
static comparison.

The three unused middle arguments have inferred types. Unknown payloads
remain opaque and the consumer of the discarded ring result is unresolved.
Cycles and invalid Rust enum representations are outside the test model.
A next question is whether each caller's level traversal and mode switch
can be matched end to end with the same data and panic bindings.
