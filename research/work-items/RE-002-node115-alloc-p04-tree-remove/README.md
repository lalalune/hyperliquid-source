# RE-002 node #115: BTreeMap::remove for one u64-keyed row, built with six codegen units

Issue #11390 (rust-alloc part p04). Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One function compiled with Rust 1.95.0 (ThinLTO, `codegen-units = 6`) equals two complete `.eh_frame` FDEs of
node #115, 1,260 bytes. Every byte outside the 7 relocation fields of each window is equal, the function has no exception
table, and every relocation field resolves consistently (`offline.log`). Both windows are code of Rust `alloc`
(`dependency: rust-alloc`) called from foundation code; component `foundation`, no first-party credit and no gate.

| Window | Bytes | Function |
| --- | ---: | --- |
| `0x51d5130` | 630 | `BTreeMap<u64, V>::remove` (caller `0x4dde450`) |
| `0x51d5d20` | 630 | `BTreeMap<u64, V>::remove`, a second copy of the same body (caller `0x4ddfa30`) |

## Source

`src/bin/l1map_operations_c104.rs` instantiates the `operations!` macro of
[RE-001-node115-alt-l1map-ops](../RE-001-node115-alt-l1map-ops/README.md) for one row:
`u64 => Pair<Pair<[u64; 4], Pair<u16, bool>>, [u64; 8]>`. That value is a layout stand-in, not the node's type: 104 bytes,
alignment 8, and a `bool` at value offset 34 whose free value 2 encodes `None`. `rebuild.py` reuses the scan, names,
comparison and relocation checks of the ops packet, pointed at this directory.

## Observations (node bytes)

- Both node functions are 630 bytes and equal outside rip-relative displacements. The owner table
  (RE-001-node115-function-owners) gives them `sysroot:alloc` by library location; their callers `0x4dde450` and
  `0x4ddfa30` (907 bytes each) are registered foundation code.
- The key search (`cmp 0x10(%rax,%rsi,8),%rdx` over the leaf keys, length at `+0x4da`) is inline in `remove`;
  `remove_kv_tracking` stays out of line (`call 0x4d30c80`, already registered by another packet).
- Frame `sub $0x178,%rsp`; the `None` result stores 2 (`mov $0x2,%bpl` ... `mov %bpl,0x22(%rbx)`) into byte 34 of the
  returned value.

## Codegen units (from the sweep in offline.log)

With the same source, the length of `remove` depends on the unit count: one unit inlines it into its caller, two and
three give 263 bytes (the search stays separate), four, five, eight and sixteen give 654 bytes, and six and seven give
630 bytes, the node length. Six is recorded in `Cargo.toml`. It is a build device that reproduces the node's partitioning
for this function, not a claim about the node's own build settings. Earlier value stand-ins
(`Three<Bytes<34>, bool, Bytes<69>>`, `Option<Bytes<69>>`, a plain tuple) gave 654 or 609 bytes with the default units;
those trials are not in this packet.

## Unknowns

- The real value type of this row: the bytes fix only its size, alignment and the niche byte.

## Reproduce

    python3 -B research/work-items/RE-002-node115-alloc-p04-tree-remove/rebuild.py              (replay from bodies.bin)
    python3 -B research/work-items/RE-002-node115-alloc-p04-tree-remove/rebuild.py --build DIR  (compile and compare)
    python3 -B research/work-items/RE-002-node115-alloc-p04-tree-remove/offline.py DIR > offline.log
    python3 tools/run_tests.py --only tests/test_node115_alloc_p04_tree_remove.py
