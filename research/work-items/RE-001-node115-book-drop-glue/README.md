# RE-001 #3906: drop glue of a two-sided book 0x26a8e10 and 0x26b6d70 (1,219 B each)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Windows: `0x26a8e10..0x26a92d3` and its sibling for another row type `0x26b6d70..0x26b7233`, complete `.eh_frame` FDEs. Component: foundation.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, v0 mangling, ThinLTO, 16 codegen units; indexmap 2.7.1 and
  hashbrown 0.15.2 from `src/node115-risk-spot-hold-reserve/vendor`, allocator-api2 0.2.22 from `RE-001-node115-lru-record-drop/vendor`.

## Question

Which type is dropped here, and in what shape does it leave these bytes?

## Result

| Window | Bytes | Raw equal | Relocation fields | Other differences |
|---|---:|---:|---:|---:|
| `0x26a8e10` | 1219/1219 | 1074 | 39 (156 B) | 0 |
| `0x26b6d70` | 1219/1219 | 1067 | 39 (156 B) | 0 |

Both windows are one compiled body; they differ only in the functions called for one side and for the last map. The body is unlinked; the
destination of every field was read from #115 and is not placed. Text operands are compared; fields marked `unchecked_data` in
`records.json` are only read.

## Read from #115

| Offset | Field |
|---:|---|
| `0x00` | IndexMap, 24-byte buckets, hasher without state (0x38 bytes) |
| `0x38` | IndexMap, 0xa0-byte buckets, 16 bytes of hasher state (0x48 bytes) |
| `0x80` | vector of 0x110-byte slots, then 16 bytes that need no drop |
| `0xa8`, `0xc8` | the two sides: a sorted map kept as a deque of 0x88-byte rows or as a B-tree with 0x80-byte values |
| `0xe8` | a third map of the same kind with 0x70-byte rows |

A slot is empty when the 32-bit word at its start is 2. Otherwise it owns a vector of 8-byte items at `0x50` and an optional vector of
32-byte items at `0x78`. The drop order is sides, `0x00`, `0x38`, slots, third map.

## Chosen here, not read from #115

- Names, and the split of bytes that need no drop. The vector and the 16 bytes after it are written as a slab (entries, length, next).
- The empty mark 2 sits in the tag of an `Option<u32>`. The compiler would prefer the larger niche of the vectors, so these are wrapped in
  `Cell` here. The real type probably is an enum with two forms. Without the wrapper (`neg_plain_vectors`) the body differs.
- The value of the side tree is a stand-in of the right size, 0x80 bytes. Its drop has to be too large to inline into the tree walk
  (`0x2480ed0`, 1,030 B in #115, not reproduced here). With a small one (`neg_small_leaf`) the body differs.
- The functions after `Book` in `main.rs` only give the drop functions further callers, as the node does.

## Features of hashbrown

The bytes depend on two features of hashbrown 0.15.2, which are on by default but which indexmap alone does not switch on. In our builds the
body has 1,172 B without `inline-more`. With `inline-more` but without `allocator-api2` it has 1,219 B, and the two places that free an index
table differ from #115. With both, all bytes agree. So the node very likely builds this hashbrown version with both features.

## Not established

The types of the elements and the owner of the book. The called functions are not compared. No gate changes.

## Reproduce

    p=research/work-items/RE-001-node115-book-drop-glue
    python3 -B $p/verify.py --self-test --rebuild        (about two minutes, about 100 MB in the temporary folder)
    python3 -B tools/run_tests.py --only tests/test_book_drop_glue_115.py

`--self-test` rejects 8 one-bit changes per window and one shifted relocation, and checks the direct call destinations. `--rebuild` makes
two builds, each under an empty `CARGO_HOME`, and requires identical output and two failing source controls. `offline.log` is one run.
