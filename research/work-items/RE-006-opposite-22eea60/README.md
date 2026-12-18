# RE-006 #3915 · Which tree step and cleanup serve the opposite-side readers?

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, exclusive ends. Base ba7c4626f7. Static only.

## Evidence

The [earlier disassembly](../RE-001-node115-book-opposite-row-copy/)
established the row selection and two owned copies at 0x22eea60.
The [original Rust comparison](../RE-006-node115-orderbook-fde-rebuild/)
used an iterator stand-in. This build calls a separate [Rust step](step.rs)
which advances the actual B-tree iterator. Its complete 548-byte body
matches 0x2389af0..0x2389d14 after placement, including both panic paths.
The symbol referenced by each reader resolves to that same compiled step.

| Pair caller | Reader called twice | Caller raw | Reader raw |
|---|---|---:|---:|
| 0x22f5f50..0x22f5fe7 | 0x22eea60..0x22eef84 | 132/151 | 1258/1316 |
| 0x22f5ff0..0x22f6087 | 0x22eef90..0x22ef4b4 | 132/151 | 1259/1316 |

Each caller invokes its own reader at +0x17 and +0x2c with side 0
then 1. Both call 0x2312360 at +0x8a on unwind. Swapping reader
destinations fails. Both readers call the tree step at +0x144.
The side byte XOR 1 selects a 32-byte map at book+0xa8. A missing
first entry, missing level head or unavailable slab slot invokes
unwrap_failed. The slot check includes the length at +0x90 and tag
2 at the 272-byte stride. The reader copies vectors with 8-byte
and 32-byte elements. The second uses the capacity niche at row+0x78.
The matching cleanup at 0x2312360..0x23123a1 calls and tail-jumps
through the sdallocx slot at operands +0x19 and +0x3b.

## Implementation and comparison

[opposite.py](opposite.py) extracts the MIT allocator shim, SmallMap and
topord model from lib_jem.rs in the original comparison, checks its source
digest and removes large_next. The two owner markers retain distinct
entrypoints via the existing baseline SSE2 attribute on the second copy.
Both use the same 128-byte Level from step.rs. This is a layout inference.
The original module split, market identities and type names remain unknown.

The one-unit book build reproduces both readers and callers together with
the step. Its cleanup is 60 bytes. Two units yield a matching 65-byte
cleanup and the same two callers but 1,312-byte readers. Both builds
use two units for step.rs. The two configurations are recorded separately.
The four original unplaced bodies and relocation shapes agree. After
placing 40 operands, 2,781/2,934 raw-equal bytes become 2,934/2,934.
No masks. Four existing IDs retain their previous candidates. The tree
step and cleanup receive no additional coverage.

[Offline log](offline.log) gives raw and placed SHA-256, decimal mismatch
offsets, relocation symbols and frame records. Fixed addresses observed
on #115 supply S in S-4-P. The verifier checks the relative GOT entries,
memcpy GLOB_DAT and resume PLT. The two navigate.rs Locations match
the compiled records. For book.rs the three unwrap expressions map
to l1/src/book/book/mod.rs at 1148:79, 1149:54 and 1149:64. This file
and coordinate mapping is an explicit assumption checked against target
data. The standalone source has different coordinates. All six CIEs
and placed frame instructions agree. The second reader's object FDE
has four more trailing zero bytes, checked separately. All five LSDAs
match. The cleanup has no LSDA. Controls reject truncated or changed
code, changes at every relocation, swapped calls, corrupt frame and
exception data, and the three wrong extents.

## Reproduce

Linux x86-64, Python 3.12, pyelftools 0.33, Capstone 5.0.7, rustc
1.95.0. From repository root with an existing work directory, run

```sh
p=research/work-items/RE-006-opposite-22eea60
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/opposite.py" >work/opposite-replay.log
cmp "$p/offline.log" work/opposite-replay.log
python3 -B -m unittest tests.test_orderbook_best_prices_115 tests.test_byte_window_overlaps tests.test_twenty_bookstate_static
```

Each configuration builds twice with rustc +1.95.0, edition 2021,
-O, overflow checks, embedded bitcode, inline threshold 225, PIE
rlibs and ThinLTO with save-temps and a no-op linker. No external
Cargo dependencies. The comparator uses MIT object and target readers
from the best-price and level-option packets. Use --generate to
regenerate placed.bin and redirect output to offline.log. Run
--register for the fp-orderbook shard via byte_windows_io, then
`make catalogue`. No captured code or compiled probe runs.

No gate change. The allocation and panic bodies, complete incoming
call set, original build layout and whole-component denominator remain
open. No vtable is required for the direct calls here. Next determine
which compilation boundary keeps both the 65-byte drop and the
1,316-byte readers in a single build.
