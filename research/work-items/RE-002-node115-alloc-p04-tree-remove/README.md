# RE-002 node #115: BTreeMap::remove and pop_first for four rows, built with six codegen units

Issue #11390 (rust-alloc part p04). Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** Four functions compiled with Rust 1.95.0 (ThinLTO, `codegen-units = 6`) equal five complete `.eh_frame` FDEs
of node #115, 2,591 bytes. Every byte outside the 50 relocation fields is equal, the exception tables are equal, and
every relocation field resolves consistently (`offline.log`). All five windows are code of Rust `alloc`
(`dependency: rust-alloc`) called from foundation code; component `foundation`, no first-party credit and no gate.

| Window | Bytes | Function |
| --- | ---: | --- |
| `0x51d5130` | 630 | `BTreeMap<u64, V>::remove`, 104-byte value (caller `0x4dde450`) |
| `0x51d58b0` | 398 | `BTreeMap<(), V>::remove`, 272-byte value (caller: the registered foundation `L1Map::remove` at `0x4dde7e0`) |
| `0x51d5d20` | 630 | the same body, a second copy (caller `0x4ddfa30`) |
| `0x51d6870` | 444 | `BTreeMap<u64, V>::remove`, 168-byte value (single caller in the unregistered foundation `L1Map::remove` at `0x4ddc860`) |
| `0x51d9e00` | 489 | `BTreeMap<u64, V>::pop_first`, 56-byte value (single caller in unregistered foundation L1Map code at `0x4de3f20`) |

## Source

`src/bin/l1map_operations_c104.rs` instantiates the `operations!` macro of
[RE-001-node115-alt-l1map-ops](../RE-001-node115-alt-l1map-ops/README.md) for one row:
`u64 => Pair<Pair<[u64; 4], Pair<u16, bool>>, [u64; 8]>`. That value is a layout stand-in, not the node's type: 104 bytes,
alignment 8, and a `bool` at value offset 34 whose free value 2 encodes `None`. `rebuild.py` reuses the scan, names,
comparison and relocation checks of the ops packet, pointed at this directory.

`src/bin/l1map_operations_c168.rs` instantiates the same macro for a second row, compiled as its own binary:
`u64 => Pair<Vec<Words<4>>, Pair<OutOfLine<2>, Pair<OutOfLine<2>, OutOfLine<14>>>>`. Also a layout stand-in: 168 bytes,
a `Vec` of 32-byte elements first (its capacity word carries the `None` niche, `0x8000000000000000`), then plain
words whose destructor is never inlined, standing in for fields that the node drops in a separate function.

`src/bin/l1map_operations_u272.rs` is the third row: `() => Pair<Tag, Pair<Vec<Words<4>>, Pair<OutOfLine<2>,
Pair<OutOfLine<2>, OutOfLine<26>>>>>`, where `Tag` is an 8-byte enum with 135 values. Also a layout stand-in: 272 bytes,
the tag first (its free value 135 encodes `None`), then a `Vec` and out-of-line fields.

`src/bin/l1map_operations_w64.rs` is the fourth row: `u64 => Pair<Option<Vec<Words<4>>>, Pair<OutOfLine<2>,
Pair<OutOfLine<1>, OutOfLine<1>>>>`, 56 bytes. Its compared function is `BTreeMap::pop_first`: rustc inlines it into the
probe wrapper `tree_pop_first`, so the recorded symbol is that wrapper (family `pop_first` in `rebuild.py`); the body
is the node's `BTreeMap::pop_first`, not a wrapper of the node's.

## Observations (node bytes)

- 104-byte row: both node functions are 630 bytes and equal outside rip-relative displacements. The owner table
  (RE-001-node115-function-owners) gives them `sysroot:alloc` by library location; their callers `0x4dde450` and
  `0x4ddfa30` (907 bytes each) are registered foundation code.
- The key search (`cmp 0x10(%rax,%rsi,8),%rdx` over the leaf keys, length at `+0x4da`) is inline in `remove`;
  `remove_kv_tracking` stays out of line (`call 0x4d30c80`, already registered by another packet).
- Frame `sub $0x178,%rsp`; the `None` result stores 2 (`mov $0x2,%bpl` ... `mov %bpl,0x22(%rbx)`) into byte 34 of the
  returned value.
- `0x51d6870` (168-byte row): leaf length at `+0x79a`, edges at `+0x7a0`, internal node size `0x800`. It calls
  `remove_kv_tracking` at `0x4d30420` (registered by another packet, 730 bytes; this build gives the same length), copies
  the 176-byte pair, and on unwind drops the value by calling `0x51c3c40`, which releases a tokio-channel field, `Arc`
  fields, a `Vec` of 32-byte elements and more: the real value is a first-party struct that this packet does not name.
- `0x51d58b0` (272-byte row): no key comparison at all; the search stops at index 0 of the first node whose length
  (`+0xbba`) is not zero, which is what a zero-sized key with `Ord` always `Equal` gives; leaf values fill
  `0xbb0` = 11 x 272 bytes, internal node size `0xc20`. `None` is `mov $0x87,%r12d` stored as the first word. It calls
  `remove_kv_tracking` at `0x4d35890` (registered by another packet, 706 bytes; this build gives the same length) and, on
  unwind, the value drop `0x51ba980`, and the body ends with a call through the GOT slot `0x64df4c0` (inferred: the panic-in-cleanup pad, so that drop may unwind). A stand-in
  without the `Vec` (only out-of-line words after the tag) has a drop that cannot unwind and gives 392 bytes without that
  call (scratch trial, not in this packet).
- `0x51d9e00` (56-byte row): descends edge 0 (`+0x2d0`) with an eight-way unrolled loop, checks the leaf length at
  `+0x2ca`, calls `remove_kv_tracking` at `0x4d370d0` (registered by another packet), returns the 64-byte pair in four
  vector moves and writes `0x8000000000000001` at pair offset 8 for `None`: the value starts with a field that already
  uses the first free capacity value (an `Option<Vec<_>>` fits). On unwind it drops the value by calling `0x51c68d0`.
  Stand-ins `Pair<Option<Vec<u64>>, Pair<OutOfLine<2>, OutOfLine<2>>>` and `Pair<Option<Vec<u8>>, OutOfLine<4>>` gave
  483 bytes (scratch trials, not in this packet).

## Codegen units (from the sweep in offline.log)

With the same source, the length of `remove` depends on the unit count: one unit inlines it into its caller, two and
three give 263 bytes (the search stays separate), four, five, eight and sixteen give 654 bytes, and six and seven give
630 bytes, the node length. Six is recorded in `Cargo.toml`. It is a build device that reproduces the node's partitioning
for this function, not a claim about the node's own build settings. Earlier value stand-ins
(`Three<Bytes<34>, bool, Bytes<69>>`, `Option<Bytes<69>>`, a plain tuple) gave 654 or 609 bytes with the default units;
those trials are not in this packet.

For the 168-byte row the sweep gives: one unit inlined, two and three 435 bytes, four, five and sixteen 211 bytes, six,
seven and eight 444 bytes (the node length). Value stand-ins with one `OutOfLine<18>` or two `OutOfLine<9>` fields after
the `Vec` gave 438 bytes at six units (scratch trials, not in this packet).

For the 272-byte row: one unit inlined, two and three 389 bytes, four, five and sixteen 170 bytes, six, seven and
eight 398 bytes (the node length).

For the 56-byte row (pop_first) see the "w64" lines of offline.log; the node length is 489 bytes.

## Unknowns

- The real value types of all four rows: the bytes fix only their size, alignment, niche and which fields are dropped out
  of line.

## Reproduce

    python3 -B research/work-items/RE-002-node115-alloc-p04-tree-remove/rebuild.py              (replay from bodies.bin)
    python3 -B research/work-items/RE-002-node115-alloc-p04-tree-remove/rebuild.py --build DIR  (compile and compare)
    python3 -B research/work-items/RE-002-node115-alloc-p04-tree-remove/offline.py DIR > offline.log
    python3 tools/run_tests.py --only tests/test_node115_alloc_p04_tree_remove.py
