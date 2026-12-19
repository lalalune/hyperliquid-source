# RE-002: which value gives node #115 the B-tree insert_recursing at 0x1c9f620 and 0x4c84080?

- Component ID: `foundation`, dependency `rust-alloc` (issue #11390, Rust `alloc` code)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: rustc 1.95.0 (59807616e 2026-04-14) sysroot `alloc`; tikv-jemallocator 0.6.0
  and its build dependencies from the vendored copies named in Cargo.toml (no download)
- Claim status: observation for the two byte comparisons; inference for the stand-in types
- Scope included and excluded: two complete `.eh_frame` FDEs that had no registered window. 0x1c9f620 is on the
  open list of RE-002-node115-alloc-evidence-inventory and is the unmatched row named in the negative results of
  RE-002-node115-alloc-p03-entry-layouts. Their `insert_entry` callers 0x26dd5f0 and 0x51ed440 were registered by
  that packet. The value drops and the first-party map names are not covered.

## Result

One probe library, compiled with Rust 1.95.0 (ThinLTO, jemalloc, 16 codegen units; rebuild.py BUILDS), emits one
function that equals two FDEs of the node. Every byte outside the relocation fields and the exception table is equal,
and every relocation field resolves to one consistent target (records.json, `operands`).

<!-- table -->
| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| rust-alloc | `BTreeMap::insert_recursing` | 1 | 2 | 6,000 | 5,472 |
| Total | | 1 | 2 | 6,000 | 5,472 |
<!-- /table -->

| `insert_recursing` | Called by `insert_entry` | Call site |
| --- | --- | --- |
| 0x1c9f620 (3,000 B) | 0x26dd5f0 | 0x26dd637 |
| 0x4c84080 (3,000 B) | 0x51ed440 | 0x51ed487 |

The two windows are the same body at two addresses; one probe function is compared against both.

## Evidence (observed in the node)

- Node layout read from 0x1c9f620: no keys, values at `node + idx*0x110`, parent link at +0xbb0, length at +0xbba;
  leaves are 0xbc0 bytes (0x1c9f72f) and internal nodes 0xc20 (0x1c9f9a0). The key is zero-sized with alignment 4
  (a `[u128; 0]` key changes the allocation alignment, RE-002-node115-alloc-p03-entry-layouts).
- The function copies the 0x110-byte value argument to the stack on entry (`memcpy` at 0x1c9f652) and its cleanup
  pads drop it with 0x1c56b50 (seven calls).
- The split result is tested with `cmpq $0x87, 0x8(%rsp)` (0x1c9f87a, 0x1c9fcac): a full word, one past the value's
  None tag.
- The value drop 0x1c56b50 tests `cmpl $0x86, (%rdi)` and otherwise calls 0x1c5df90 on value+0 (a jump table over the
  first word: `tag - 0x14`, default arm 0x4d, 0x6e arms). It then drops value+0xf0: when the word there is
  0x8000000000000000, a B-tree at +0xf8 (0x247fd40); otherwise 0x24fd190 drops the elements of a `VecDeque`
  (capacity, pointer, head, length; the head and wrap arithmetic at 0x24fd1a4..0x24fd1c3) and the buffer of
  `capacity * 0x130` bytes is freed.
- So the value is a 0xf0-byte optional enum whose None is 0x86 in a word-sized tag, followed by a 0x20-byte
  `VecDeque`-or-B-tree enum. rustc uses the larger niche for `Option<SplitResult>`: a word tag with 0x86 used
  leaves more values than a deque capacity, so the niche is 0x87.

## Implementation and comparison

src/lib.rs declares `Key = [char; 0]` and `Value = repr(C) (Option<Act>, Rows)`. `Act` has 134 variants whose
payloads start with a word, so rustc widens the tag to a word. `Rows` is `enum { Deque(VecDeque<_>), Map(BTreeMap<_,
_>) }` and `VecDeque` is 0x20 bytes, so the map fits behind its capacity niche. One `Act`
variant holds an `Arc<String>`, whose drop hands the field's address to the out-of-line `Arc::drop_slow`; that keeps
the entry copy (Correction below). `Value` has no `Drop` impl, like the node's 0x1c56b50. The probe calls `BTreeMap::insert` from two functions whose addresses are taken.
Its `insert_entry` is 366 bytes like 0x26dd5f0, which is already registered, so the search reports only
`insert_recursing`. rebuild.py is the comparison of RE-001-node115-alt-l1map-rows: relocation fields are masked,
the exception table must be equal, and each field is resolved in the node. Callee bodies are not compared.
Nothing is executed.

Controls (tests/test_node115_btree_act_rows.py):
- a replay of the stored records;
- one-bit changes at 16 unmasked offsets of each window;
- a changed exception table;
- the two niche immediates set to 0x86;
- a 0x108-byte entry copy.

Each of the last four is rejected.

## Correction (2026-12-19): the `Drop` stand-in is replaced by an `Arc` field

The first version of this packet gave `Value` a `Drop` impl that only called `black_box(&self.0)`. The node has no
such impl. Observed in the node's `Act` drop 0x1c5df90 (793 B, jump table at 0x5cd190): its arms tail-call 21
distinct out-of-line drops with an address inside the value, 19 of them with value+8 (`addq $0x8, %rdi` then `jmp`,
e.g. 0x1c57fd0, 0x1c547d0, 0x1c55c20), 0x1c5d540 with the value itself and 0x1c573d0 with value+0x58; one arm also
calls 0x1c57cc0 on value+0x38. Inference: the node's copy on
entry comes from a value drop that passes field addresses to functions the optimizer does not see through, not from a
`Drop` impl. Replacing one `u64` variant with `Shared(Arc<String>)` and deleting the `Drop` impl gives the same body
(bodies.bin is byte-for-byte unchanged). The only change in records.json is the name of the one cleanup drop symbol,
`drop_in_place::<Value>` where it was `drop_in_place::<((), Value)>` (relocation at body offset 2947; it resolves to
the same node target as before). Payload types tried in place of the `Arc` field, same source otherwise:

| `Act` field | `insert_recursing` | Entry copy |
| --- | ---: | --- |
| `Arc<String>` (kept) | 3,000 B, equal | yes |
| `std::io::BufWriter<std::fs::File>` (its `Drop` calls `flush_buf(&mut self)`) | 3,000 B, equal | yes |
| `Box<dyn Fn()>` | 2,986 B | no |
| `std::sync::mpsc::Sender<u64>` | 2,986 B | no |
| `String` in every payload (no `Drop` impl) | 2,986 B | no |
| `std::fs::File` (an `i32` payload: the tag shrinks below a word) | 3,244 B | no |

Which real field type the node holds is not shown; `Arc` is a layout and behaviour stand-in.

## Negative results (exploratory builds, not kept in src/lib.rs)

- The same source with neither the `Drop` impl nor an `Arc` field gives 2,986 bytes, with no entry copy.
- `#[repr(u32)]` on `Act` gives 3,279 bytes. The u32 tag niche is smaller than the deque capacity niche, so the
  split-result niche moves off the tag. The earlier 3,244-byte attempt recorded in
  RE-002-node115-alloc-p03-entry-layouts used a `repr(u32)` enum without the entry copy.
- `Rows::Deque(Vec<_>, u64)` in place of `VecDeque<_>` also gives 3,000 bytes. This function does not tell a `Vec`
  plus a word from a `VecDeque`; the deque comes from the drop 0x24fd190.

## Results and limitations

- 2 windows, 6,000 bytes, dependency `rust-alloc`. No first-party credit and no gate change.
- All type names and payloads are stand-ins. The node shows only sizes, offsets, the None tag, which fields are
  dropped, and that the enum at +0 has a word-sized tag with a niche-encoded inner enum (tags below 0x14). The
  `Arc<String>` variant is also a stand-in: the node shows out-of-line field drops, not which types they drop.
- Next question: name the first-party map and its value enum. 0x1c5df90 is the value enum's drop and its jump table
  at 0x5cd190 lists the arms.

## Reproduce

```sh
P=research/work-items/RE-002-node115-btree-act-rows
python3 -B $P/rebuild.py --build BUILD      # compiles the probe, compares the fresh body
python3 -B $P/rebuild.py                    # compares the stored bodies.bin
python3 -B $P/register.py                   # checks the registry shard and evidence pins
python3 -B tools/run_tests.py --only tests/test_node115_btree_act_rows.py
```
