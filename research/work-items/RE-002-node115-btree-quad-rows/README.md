# RE-002: which value gives node #115 the B-tree insert_recursing at 0x1cb0890 and 0x4c65430?

- Component ID: `foundation`, dependency `rust-alloc` (issue #11390, Rust `alloc` code)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: rustc 1.95.0 (59807616e 2026-04-14) sysroot `alloc`; tikv-jemallocator 0.6.0
  and its build dependencies from the vendored copies named in Cargo.toml (no download)
- Claim status: observation for the two byte comparisons; inference for the stand-in types
- Scope included and excluded: two complete `.eh_frame` FDEs that had no registered window (both on the open list
  of RE-002-node115-alloc-evidence-inventory). Their `insert_entry` callers 0x26d97e0 and 0x51ed290 were registered by
  RE-002-node115-alloc-p03-entry-layouts; the value drops and the first-party map names are not covered.

## Result

One probe library, compiled with Rust 1.95.0 (ThinLTO, jemalloc, 16 codegen units; rebuild.py BUILDS), emits one
function that equals two FDEs of the node. Every byte outside the relocation fields and the exception table is equal,
and every relocation field resolves to one consistent target (records.json, `operands`).

<!-- table -->
| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| rust-alloc | `BTreeMap::insert_recursing` | 1 | 2 | 8,246 | 7,646 |
| Total | | 1 | 2 | 8,246 | 7,646 |
<!-- /table -->

| `insert_recursing` | Called by `insert_entry` | Call site |
| --- | --- | --- |
| 0x1cb0890 (4,123 B) | 0x26d97e0 | 0x26d9843 |
| 0x4c65430 (4,123 B) | 0x51ed290 | 0x51ed2f3 |

The two windows are the same body at two addresses; one probe function is compared against both.

## Evidence (observed in the node)

- Node layout read from 0x1cb0890: keys at `node + idx*32`, values at `node + 0x168 + idx*0x178`, parent index at
  +0x1190, length at +0x1192, edges at +0x1198; leaves are 0x1198 bytes and internal nodes 0x11f8 (`mov $0x11f8, %edi`
  before the allocator call at 0x1cb1060). So the key is 32 bytes without drop glue and the value is 0x178 bytes.
- The function copies the 0x178-byte value argument to the stack on entry (0x1cb08af..0x1cb08c3, `memcpy` of 0x178
  bytes to `rsp+0x418`), and its cleanup pads drop that copy.
- The split result is tested against 0x8000000000000000 four times (`movabs` at 0x1cb0a29, 0x1cb0d03, 0x1cb0f26,
  0x1cb1491): the `Option<SplitResult>` niche is the first free value of a `Vec` capacity.
- The value drop 0x1c5fe10 frees a `Vec` of 32-byte rows at value+0 (capacity at +0, pointer at +8, `shl $5`) and
  tail-calls 0x1c5d950 on value+0x18. 0x1c54d90 (the `(key, value)` drop in a pad) does the same at +0x20/+0x38.
- 0x1c5d950 (value+0x18, 0x160 bytes) reads the first word as a niche tag. 0x8000000000000001 selects a variant
  whose payload at +8 is either a `Vec` of 96-byte rows or (tag 0x8000000000000000) a B-tree at +0x10; it returns
  without touching the rest. Any other first word is the dataful variant with three dropped fields: at +0 a `Vec` of
  96-byte rows or (0x8000000000000000) a B-tree at +8; at +0x68 a `Vec` of 0x68-byte rows or a B-tree at +0x70 dropped
  by 0x247e180; at +0x90 the same as +0 with 0x8000000000000001 meaning nothing to drop (an `Option`). The words in
  between are not touched.
- The B-tree behind +0 and +0x90 has 0x400-byte leaves and 0x460-byte internal nodes (`dying_next` 0x2448aa0); the
  one at +0x68 has its parent link at +0x370, length at +0x456 and edges at +0x458 (0x247e180). Neither drops its
  elements.

## Implementation and comparison

src/lib.rs declares `Key = [u64; 4]` and `Value = repr(C) (Vec<[u64; 4]>, Tail)` with `Tail` as read above. Two
details decide the bytes:

1. The 96-byte-row field is `enum { Rows(Vec<_>, u64), Map(BTreeMap<_, _>) }`. rustc places the map behind the
   capacity niche only if it fits inside the largest variant, so the dataful variant must be 0x20 bytes; a plain
   `Rows(Vec<_>)` gives a tagged enum, the split-result niche becomes `cmp $3` and `insert_recursing` grows to
   4,356 bytes (with the opaque drop of item 2: 4,418 bytes).
2. `Value` has a `Drop` impl whose body is `black_box(&self.0)`. Without an opaque drop LLVM forwards the by-move
   argument instead of copying it on entry, and `insert_recursing` is 4,090 bytes with a 0x868-byte frame. With it
   the probe makes the node's entry copy, 0x878-byte frame and 4,123 bytes. The node's value drop 0x1c5fe10 calls no
   `Drop` impl, so this is a stand-in for whatever keeps the node's value drop opaque to the optimizer at this call
   site.

   Added 2026-12-19: the same source without the `Drop` impl, built with `-Cllvm-args=-import-instr-limit=70` (the
   ThinLTO import device of RE-002-node115-btree-owned-values), also gives 4,123 bytes. They equal 0x1cb0890 outside
   the relocation fields (a quick check; relocation targets not resolved; exploratory, not kept). This points to the
   cause: the copy appears when the value drop's callee is not imported into the module of `insert_recursing`, so LLVM
   cannot see that it does not keep the value's address. The node's value drop 0x1c5fe10 tail-calls the 659-byte
   `Tail` drop 0x1c5d950 on value+0x18. The probe's `drop_in_place::<Tail>` is 271 bytes, small enough to be imported
   at the default limit. RE-002-node115-build-plan (#11391) finds the node's import limit at its default, so in the
   node the non-import would come from the larger drop, not from the flag. RE-002-node115-btree-act-rows replaced the same stand-in with an `Arc` field, but that is
   not possible here: the node's drops show every dropped field.

The probe calls `BTreeMap::insert` from two functions whose addresses are taken, as in
RE-002-node115-alloc-p03-entry-layouts, whose scripts this packet reuses with only the crate names changed. Its
`insert_entry` is 429 bytes like 0x26d97e0, which that packet already registered, so the search here only reports
`insert_recursing`. rebuild.py uses the comparison of RE-001-node115-alt-l1map-rows: relocation fields are masked,
the exception table must be equal, and each field is resolved in the node (GOT slots of `memcpy`/`memmove`, the
allocator, panics, the drops 0x1c5fe10 and 0x1c54d90). Callee bodies are not compared. Nothing is executed.

Controls (tests/test_node115_btree_quad_rows.py): a replay of the stored records, one-bit changes at 16 unmasked
offsets of each window, a changed exception table, the four niche immediates set to 3 (the tagged layout) and a
0x170-byte entry copy are rejected.

## Negative results (exploratory builds, not kept in src/lib.rs)

- The p03 stand-in `[u64; 4] => P3<Option<Box<dyn Fn()>>, [u64; 42], Vec<u8>>` matches `insert_entry` but not
  `insert_recursing` (its niche is at the end of the value).
- Plain `Vec` variants and a plain drop: 4,356 bytes, niche `cmp $3`, no entry copy.
- Niche layout and a plain drop: 4,090 bytes, no entry copy; 4, 64 and 256 codegen units give the same 4,090 bytes.
- An `AtomicU64` or a `u128` among the untouched words changes nothing (4,356 bytes with the tagged layout).

## Results and limitations

- 2 windows, 8,246 bytes, dependency `rust-alloc`; no first-party credit and no gate change.
- All type names, the element types of the three B-trees and the untouched words are stand-ins: the node shows only
  sizes, offsets, niche tags and which fields are dropped. The `Drop` impl is a stand-in (item 2 above); the import-limit build shows the mechanism, not the node's types.
- Next question: which first-party map is this? The callers of 0x26d97e0 and 0x51ed290 build the key and value.

## Reproduce

```sh
P=research/work-items/RE-002-node115-btree-quad-rows
python3 -B $P/rebuild.py --build BUILD      # compiles the probe, compares the fresh body
python3 -B $P/rebuild.py                    # compares the stored bodies.bin
python3 -B $P/register.py                   # checks the registry shard and evidence pins
python3 -B tools/run_tests.py --only tests/test_node115_btree_quad_rows.py
```
