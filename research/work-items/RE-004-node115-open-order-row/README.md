# RE-004 · #3913 · Open-order row lookups and default row

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Rust](src/lib.rs) with the published `indexmap` 2.10.0. Static only.

## Evidence

Change types: non-ui

Proof of change: three complete FDEs from one build.

| ELF VA | Bytes | Result |
| --- | ---: | --- |
| `0x2a8a770..0x2a8a8df` | 367 | 327/327 bytes outside ten relocations equal, 328 raw equal |
| `0x2a8a600..0x2a8a76f` | 367 | 327/327 bytes outside ten relocations equal, 328 raw equal |
| `0x3d1e770..0x3d1e79b` | 43 | raw equal, no relocations |

Every relocation is bound to its linked destination. Two builds gave the same
bodies, and every one-bit change to a target body failed.
[records.json](records.json) has the target bodies, digests, differences and
bindings; the `.hex` files are the unlinked Rust bodies.

## Observations

- Both lookups return a user's row, or the shared lazy row behind slot 0x64e71a8
  when the user is absent. The index map is at state +0x968 and +0x14d8.
- 0x2a8a770 has 49 direct calls; three are checked here, including the open-order
  cap check [0x2a82220](../RE-004-node115-open-order-cap/README.md). 0x2a8a600 is
  checked from 0x2b919bd.
- 0x3d1e770 is the initializer stored in the lazy row at 0x64fd9b0. It writes
  `0xf6401a` at row +0x30 and 2 at +0x3d. The other written bytes are zero.
- `0xf6401a` is `1970 << 13 | 1 << 4 | 0xa`, chrono's packed form of 1970-01-01.
  The row therefore holds a date and time starting at the epoch. This corrects
  [fees-open-order-threshold-115](../fees-open-order-threshold-115/README.md),
  which says this constructor writes only zero words.
- A nonzero date gives the row invalid values in its last 16 bytes. rustc then
  puts the stored hash before the row, as in the node: hash +0, row +8, key +0x48.
- The bounds-check Location in the rebuilt object is `indexmap/src/map.rs:762:26`,
  as in the node. That agrees with the
  [earlier version comparison](../RE-002-node115-indexmap-version-link/README.md).

## Inference and limits

- The constructor's store order follows the declared field order. Other orders
  and types also reproduce it, so `choice`, `flag`, `byte` and the order are
  compatible choices, not recovered ones. Value 2 at +0x3d is read as a `None`
  option of `bool`; a three-value enum fits too.
- The build uses two codegen units and a second user of the map, `remove`, so that
  hash and find stay out of line. These are reproduction conditions and do not
  describe the original build.
- The called hash `0x2b6e540` and find `0x26fe6d0` belong to other packets. They
  are relocations here, and our copies are not claimed to match them.
- Names are inferred. No component gate changes.

## Reproduce

Cargo needs the three locked packages in its cache, or access to crates.io.

```
python3 research/work-items/RE-004-node115-open-order-row/verify.py
cargo +1.95.0 test --locked --manifest-path research/work-items/RE-004-node115-open-order-row/Cargo.toml
python3 -m unittest tests.test_open_order_row_115
```
