# RE-002 node #115: three tree-to-vector conversions from the map-promotion build

Issue #11390. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** Three Rust 1.95.0 `alloc` functions, `Vec<(K,V)>::from_iter(btree_map::IntoIter<K,V>)`, equal three complete
`.eh_frame` FDEs that had no registered window: `0x3db7410` (673 bytes), `0x3dba770` (709) and `0x3dc1f20` (677),
2,059 bytes in all. Every byte outside the 46 relocation fields is equal, and so are the exception tables. The relocation
fields are resolved in the node, not filled in, so the windows are relocation-qualified and not raw-equal. The code is
tagged `rust-alloc`. It gives no first-party credit and closes no gate.

## Observations

- The bodies come from the unchanged build recipe of
  [RE-001-node115-foundation-map-promotion](../RE-001-node115-foundation-map-promotion/README.md): its helper rlibs,
  its `build.sh` and its `extra.rs`. That packet compared the vector builders reached from its tree builders. These
  three are other out-of-line instances in the same driver objects. [build.py](build.py) runs the recipe, takes every
  `Vec::from_iter` of the driver objects and keeps the one body per window that passes the comparison.
- Row types of the matching instances, from their relocation symbols: `([u8; 20], Vec<u128>)` for `0x3dba770`,
  `([u32; 3], Vec<[u64; 4]>)` for `0x3dc1f20`, and a 32-byte row that needs no drop for `0x3db7410`. These are the
  stand-in types of the probe; only their size, alignment and drop shape reach the code.
- The helper `Cargo.lock` on main predates newer `node115-base` dependencies, so `--locked` fails. build.py runs
  cargo with `--offline` only and writes the lock file back byte for byte afterwards.

## Checks

- Allocation, deallocation, capacity error and cleanup panic operands must reach their one known #115 function, the
  same table the [ring-row packet](../RE-002-node115-alloc-ring-row-units/rebuild.py) uses. Other operands must reach
  an FDE start, and one source symbol must not go to two places.
- The [test](../../../tests/test_node115_alloc_promotion_tree_rows.py) replays the packet and checks that a changed code
  byte, a changed exception table and a swapped allocator symbol are rejected for each function.

## Inferences and unknowns

- Callers: `0x3db7410` is called from `0x3c37ae0`, `0x3dba770` from `0x3bf2be0`, `0x3dc1f20` from `0x3ccfa20` and
  `0x3cec4e0`. Their owners and the real key and value types were not studied.
- The same build also equals 13 more uncompared functions that are on other part lists (rust-alloc p02, p03 and p05,
  foundation p02, vaults p01). They are left to those lists and are not registered here.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-alloc-promotion-tree-rows/build.py --build work/promotion-tree-rows
python3 -B research/work-items/RE-002-node115-alloc-promotion-tree-rows/build.py
python3 -B -m unittest tests/test_node115_alloc_promotion_tree_rows.py
```

The first command needs Rust 1.95.0 for `x86_64-unknown-linux-gnu` and the vendored crates of the helper build. It
compiles the recipe and fails if a stored body changes. Nothing is executed. [offline.log](offline.log) holds the output.
