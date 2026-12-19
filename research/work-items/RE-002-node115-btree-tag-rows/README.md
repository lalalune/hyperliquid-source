# RE-002: which key gives node #115 the B-tree insert_entry at 0x3709690?

- Component ID: `foundation`, dependency `rust-alloc` (issue #11390, Rust `alloc` code)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: rustc 1.95.0 (59807616e 2026-04-14) sysroot `alloc`; tikv-jemallocator 0.6.0
  and its build dependencies from the vendored copies named in Cargo.toml (no download)
- Claim status: observation for the byte comparison; inference for the stand-in types
- Scope included and excluded: one complete `.eh_frame` FDE that had no registered window. 0x3709690 is on the open
  list of RE-002-node115-alloc-evidence-inventory (open.tsv line 492) and is the unmatched row named in the negative
  results of RE-002-node115-alloc-p03-entry-layouts. Its `insert_recursing` 0x34d1f10 is registered by
  RE-002-node115-alloc-p03-row-layouts and its value drops 0x34a49c0 / 0x36d2310 by RE-002-node115-l1map-nested-drops.
  The caller 0x3f189f0 and the first-party map name are not covered.

## Result

One probe library, compiled with Rust 1.95.0 (ThinLTO, jemalloc, 16 codegen units; rebuild.py BUILDS), emits one
function that equals the FDE. Every byte outside the relocation fields and the exception table is equal, and every
relocation field resolves to one consistent target (records.json, `operands`).

<!-- table -->
| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| rust-alloc | `BTreeMap::insert_entry` | 1 | 1 | 427 | 383 |
| Total | | 1 | 1 | 427 | 383 |
<!-- /table -->

## Evidence (observed in the node)

- 0x3709690 (427 B, LSDA 0x2c04e0) reads its `VacantEntry` argument as: 16-byte key at +0 (copied with one `movups`
  at 0x37096c0 and 0x370977b), dormant map reference at +0x10 (`leaq 0x10(%r14), %r8` at 0x37096cd), the optional
  edge handle at +0x18 (`cmpq $0x0, 0x18(%rsi)` at 0x37096a4) and the allocator at +0x30.
- Leaves are 0x328 bytes (0x3709701): keys at +0 (stride 16), parent link at +0xb0, values at +0xb8 (stride 0x38),
  length at +0x322. 0x328 is not a multiple of 16, so the key has alignment 8, not 16.
- The only caller, 0x3f18aed in 0x3f189f0 (419 B), tests the entry's first byte against 3 for `Occupied`
  (`cmpb $0x3, %bpl` at 0x3f18a03): the key's first byte is a tag with three valid values whose niche the `Entry`
  enum uses. It builds the 0x38-byte default value with 0x36738e0.
- The two cleanup pads call two different drops with equal 171-byte bodies: 0x34a49c0 on the stack copy of the
  value and 0x36d2310 on the value argument. Each tests the first word: 0x8000000000000000 selects a B-tree at +8
  walked by 0x3904b80; otherwise a buffer of `capacity * 0x30` bytes is freed.

## Implementation and comparison

src/lib.rs declares `Key = (Tag, u32, u64)` with a three-variant `Tag`, and `Value = repr(C) (Rows, [u64; 3])` where
`Rows` is `enum { Rows(Vec<[u64; 6]>, u64), Map(BTreeMap<u64, u64>) }`. rustc 1.95 puts the field with the largest
niche first when it can: a key that starts with a niche byte goes before the dormant map reference (a `NonNull`, one
niche value) in `VacantEntry`, as in the node. The key has three fields, so it is passed by reference, not as a
scalar pair. The probe also emits two copies of the value drop, and the two cleanup calls resolve to the node's two
copies. The probe calls `BTreeMap::insert` from two functions whose addresses are taken. rebuild.py is the comparison
of RE-001-node115-alt-l1map-rows: relocation fields are masked, the exception table must be equal, and each field
is resolved in the node. Callee bodies are not compared. Nothing is executed.

The same build also emits a 4,392-byte `insert_recursing` equal to 0x34d1f10 outside its relocation fields (already
registered; not claimed here).

Controls (tests/test_node115_btree_tag_rows.py):
- a replay of the stored records;
- the two drop calls resolve to 0x34a49c0 and 0x36d2310;
- one-bit changes at 16 unmasked offsets and a changed exception table;
- the handle displacement 0x18 set to 0x10 and the map displacement 0x10 set to 0 (the layout of a key without a
  leading niche), and the leaf size 0x328 set to 0x330 (an alignment-16 key).

Each changed body is rejected.

## Negative results (exploratory builds, not kept in src/lib.rs)

`insert_entry` built with other 16-byte keys, same value and build:

| Key | `insert_entry` | Layout |
| --- | ---: | --- |
| `(Tag, u32, u64)` (kept) | 427 B, equal | key +0, map +0x10, handle +0x18 |
| `#[repr(C)] struct { b: bool, x: u32, a: u64 }` | 427 B, equal | same |
| `[u64; 2]` | 425 B | map +0, key +8, handle +0x18 |
| `(u64, u32, bool)` | 425 B | handle +0, map +0x18, key +0x20 |
| `(u64, bool, bool)`, `(bool, u64, u32)`, `(u64, u32, char)`, `(u64, [bool; 8])`, `(u64, Tag, u32)`, `struct { a: u64, x: u32, b: bool }`, `struct { s: Tag, x: u32, a: u64 }` | 425 B | the same 341 differing bytes as `(u64, u32, bool)` (not disassembled) |
| `(u64, bool)` (a scalar pair, passed in registers) | 438 B | handle +0, map +0x18, key +0x20 |
| `u128` | 438 B | leaf 0x330 (alignment 16) |

The struct with the same field types as the kept tuple, `struct { s: Tag, x: u32, a: u64 }`, does not match; why
the struct and the tuple get different `VacantEntry` layouts was not investigated. Every key above gives the 4,392-byte
`insert_recursing` of 0x34d1f10 except `u128` (4,398 B) and `(u64, bool)` (4,406 B).

## Results and limitations

- 1 window, 427 bytes, dependency `rust-alloc`. No first-party credit and no gate change.
- All type names are stand-ins. The node shows the key's size, alignment, the three-value tag in its first byte and
  its position in `VacantEntry`, not its other fields; the value's fields beyond the `Vec`-or-map word are plain.
- Next question: the first-party map behind the caller 0x3f189f0, whose entry also has a path for tag 2 (0x3f18a53)
  that calls 0x454bf20 instead of `insert_entry`.

## Reproduce

```sh
P=research/work-items/RE-002-node115-btree-tag-rows
python3 -B $P/rebuild.py --build BUILD      # compiles the probe, compares the fresh body
python3 -B $P/rebuild.py                    # compares the stored bodies.bin
python3 -B $P/register.py                   # checks the registry shard and evidence pins
python3 -B tools/run_tests.py --only tests/test_node115_btree_tag_rows.py
```
