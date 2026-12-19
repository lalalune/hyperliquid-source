# RE-002 node #115: map rows read from VacantEntry::insert_entry code

Issue #11390, part `rust-alloc-p03`. Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe library, compiled with Rust 1.95.0 (ThinLTO, jemalloc, 16 codegen units; rebuild.py BUILDS),
emits eight functions that equal ten complete `.eh_frame` FDEs of the node with no registered window at discovery. Every
byte outside the relocation fields and every exception table is equal. [records.json](records.json) has each
comparison; [offline.log](offline.log) has the commands and their output. Every function name in the records starts
with the build that emitted it (`full-16:`).

<!-- table -->
| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| rust-alloc | `BTreeMap::insert_recursing` | 2 | 2 | 6,865 | 6,473 |
| rust-alloc | `BTreeMap::insert_entry` | 6 | 8 | 3,179 | 2,823 |
| Total | | 8 | 10 | 10,044 | 9,296 |
<!-- /table -->

All windows are dependency code (`rust-alloc`) and no first-party credit. All ten are on the `rust-alloc-p03`
part list. Relocation fields are masked in the comparison and resolved for consistency by the shared checker of
RE-001-node115-alt-l1map-ops; callee bodies are not compared.

## How the rows were found

Observed in the node `VacantEntry::insert_entry` bodies: the key is stored into the leaf at `len * size_of::<K>()`
and the value is copied into the value array with its size as the stride; the value drop called on the cleanup path
gives the owned fields. The probe then declares one `BTreeMap<K, V>` per row (src/lib.rs) and calls `insert` from
two functions whose addresses are taken so that `insert_entry` stays out of line.

| Window | Key | Value stand-in |
| --- | --- | --- |
| 0x26d7a10 | `u64` | `P3<[u64; 10], String, [u64; 3]>` |
| 0x26d97e0, 0x51ed290 | `[u64; 4]` | `P3<Option<Box<dyn Fn()>>, [u64; 42], Vec<u8>>` (376 bytes) |
| 0x26dd5f0, 0x51ed440 | zero-sized, align 4 (`[char; 0]`) | `P3<Option<Box<dyn Fn()>>, [u64; 29], Vec<u8>>` (272 bytes) |
| 0x26dd870 | `u64` | `P3<[u64; 2], String, [u64; 10]>` (120 bytes) |
| 0x370abb0 | `i64` | `P2<Option<Vec<[u64; 3]>>, u64>` |
| 0x3502010 | `i64` | `insert_recursing` for the 0x370abb0 row |
| 0x370fd70 | zero-sized, align 1 (`[u8; 0]`) | `P2<Option<Vec<BTreeMap<u64, u64>>>, [u64; 2]>` |
| 0x34cf340 | `[u8; 0]` | `insert_recursing` for the 0x370fd70 row |

Two pairs (0x26d97e0/0x51ed290 and 0x26dd5f0/0x51ed440) are equal bodies at two addresses; one probe function is
compared against both FDEs.

Observed details that the stand-ins had to reproduce:

- 0x26dd5f0: leaf allocation 0xbc0 bytes with the parent link at +0xbb0, so the key is zero-sized; the value is 0x110
  bytes. A `[u128; 0]` key gives the right code except the allocation alignment (16 instead of 8).
- 0x26dd5f0 and 0x26d97e0 call two value drops in their cleanup and each call has its own `panic_in_cleanup`
  pad: the value drop can unwind. A value with only `String`/`Vec` fields is inferred not to unwind and gives one
  shared resume tail; an `Option<Box<dyn Fn()>>` field (drop through a vtable) gives the node's pads.
- 0x34cf340 tests the split result against 0x8000000000000001, the second niche of the value's first word, so that
  word is the capacity of an `Option<Vec<_>>`. With a plain `Vec` (first niche) `insert_entry` 0x370fd70 already
  matches but `insert_recursing` does not; with a `[i64; 0]` key 25 bytes differ in instruction order, a `[u8; 0]`
  key gives the node's order.
- 0x26dd870: the cleanup frees one string at value +0x10 inline (no drop call) and copies the rest as plain words.

`P2`/`P3` are `repr(C)` tuples, so declaration order is memory order.

## Negative results

- The other rows in src/lib.rs did not match any free FDE. They stay in the probe because removing them changes the
  codegen-unit split; the matches above were found with all of them present.
- Builds with 2, 3, 4, 6 and 8 codegen units (run 2026-12-18 on the same source) produced no further matches and
  were dropped from BUILDS.
- 0x26dcd90 (`insert_entry`, 452 bytes; caller 0x24240b0) is not matched. Observed: 32-byte key stored after the
  values, 64-byte value; the caller builds the value as a word, an empty B-tree map at +8, a word, two 32-bit fields
  and a flag byte at +0x38. Both cleanup pads call 0x24716c0 (a fully inlined B-tree drop) on value +8, and the node
  keeps a stack copy of the value for the first pad. Probes with the map at +8 call `<BTreeMap as Drop>::drop` and
  forward the copy (411 bytes); probes with an unwinding field keep the copy but drop the whole value (448 bytes,
  16 bytes differ). 64 and 256 codegen units and a second `into_iter` consumer of the map did not change this.
- 0x1c9f620 (`insert_recursing` called by 0x26dd5f0; on other part lists) is not matched. The node copies the
  0x110-byte value to the stack on entry and tests the split result against 0x87 (the value starts with an enum whose
  `None` is 0x86, 0xf0 bytes, followed by a 32-byte map). A stand-in `Option<Act>` with a 134-variant
  `repr(u32)` enum keeps `insert_entry` at the node's size but gives a 3,244-byte `insert_recursing` without the
  entry copy (node 3,000).
- 0x3709690 (`insert_entry`, 427 bytes) is not matched: the node `VacantEntry` holds the 16-byte key at +0 and the
  dormant map reference at +0x10, while every 16-byte key tried (`[u64; 2]`, `[u8; 16]`, `u128`, `(u64, bool)`)
  puts the map reference first.

## Unknowns

- The key and value types are layout stand-ins. Which first-party maps hold these rows is not shown.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-alloc-p03-entry-layouts/rebuild.py --build BUILD
python3 -B research/work-items/RE-002-node115-alloc-p03-entry-layouts/rebuild.py
python3 -B research/work-items/RE-002-node115-alloc-p03-entry-layouts/register.py
python3 -B tools/run_tests.py --only tests/test_node115_alloc_p03_entry_layouts.py
```

The build is offline from vendored crates. Nothing is executed.
