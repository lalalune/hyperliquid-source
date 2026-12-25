# RE-002 node #115: btree `Root::split_off` for U256-keyed 64-byte rows (two copies)

Issue #11390 (small-deps-p01, taking shapes from the rust-alloc-lead list). Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe program, compiled with Rust 1.95.0 (ThinLTO, jemalloc, 16 codegen units; `build.sh`, two
identical builds), emits one `alloc::collections::btree::split::Root::split_off` body that matches both complete
`.eh_frame` FDEs 0x1cd0510 and 0x4ca4ed0 (shape 7a06a15d5a) outside their 28 relocation fields each.
[census.json](census.json) has the comparison; [offline.log](offline.log) has the commands and their output.

<!-- table -->
| Attribution | Function | Windows | Bytes | Raw-equal bytes |
| --- | --- | ---: | ---: | ---: |
| foundation / rust-alloc | `Root::split_off` for `BTreeMap<U256, 32-byte value>` (0x1cd0510) | 1 | 2,507 | 2,395 |
| foundation / rust-alloc | `Root::split_off` for `BTreeMap<U256, 32-byte value>` (0x4ca4ed0) | 1 | 2,507 | 2,395 |
| Total | | 2 | 5,014 | 4,790 |
<!-- /table -->

Both windows are sysroot `alloc` code: they carry the `rust-alloc` dependency tag and are no first-party credit.
They are filed under `foundation` because their only callers are the two `L1Map::split_off` copies 0x2dd20c0 and
0x4de50a0 registered by RE-001-node115-foundation-split-off-u256 (which listed this callee as "differs": 3,211
bytes in its build).

## Observations

- Node layout in both copies: keys at +0x0, values at +0x160 (11 x 32 bytes each), parent at +0x2c0, parent index
  +0x2c8, length +0x2ca, edges from +0x2d0: 32-byte keys and 32-byte values.
- The key search compares four limbs with a `sub`/`sbb` chain, ORs the differences and tests **equality first**,
  then the borrow. ruint 1.19.0 and 1.20.0 `algorithms::cmp` test `r == 0` before `o`; ruint 1.21.1 (the version
  vendored in `src/node115-db/vendor`) tests the borrow first, and the same probe built with it gives a 2,523-byte
  body with the other branch order (`negative.sh`, offline.log). This build pins ruint 1.20.0; 1.19.0 has the same
  `cmp` source and was not built, so the evidence is "ruint 1.19 or 1.20", not a single version.
- Each copy calls its own `BalancingContext::do_merge` (twice) and `bulk_steal_left` out of line (0x1ccfc40 and
  0x1cbe590; 0x4ca3500 and 0x4c95520, all already registered). `census.py` checks every relocation field's
  destination in #115: jemalloc `malloc`/`sdallocx`, `core::panicking::panic` and `handle_alloc_error` GOT slots,
  `memcpy`/`memmove`, the two callees, the panic texts "assertion failed: right_node.len() == 0" and
  "assertion failed: len > 0", and the line and column of their `Location`s (1723:13, 367:9, 360:9 in
  `library/alloc/src/collections/btree/node.rs`).
- The `Location` file-name length differs (91 bytes, `/rustc/<commit>/...`, in #115; the local sysroot path in our
  build). It lies outside the compared bodies.

## Inferences and unknowns

- The 32-byte value is a layout stand-in (`[u64; 4]`, no drop glue); its real type is not shown.
- The probe also instantiates two `u64`-keyed maps beside the U256 map; that context was not varied, so it is not
  shown to be required.
- Which first-party maps hold these rows is inherited from the `L1Map::split_off` callers (evm 0x29a6b90; abci
  0x5601e50, 0x5605ee0).

This packet closes no gate.

## Reproduction

```sh
research/work-items/RE-002-node115-btree-split-off-u256w/build.sh OUT
python3 -B research/work-items/RE-002-node115-btree-split-off-u256w/census.py --write OUT/a OUT/b
python3 -B research/work-items/RE-002-node115-btree-split-off-u256w/census.py
research/work-items/RE-002-node115-btree-split-off-u256w/negative.sh OUT2
python3 -B tools/run_tests.py --only tests/test_btree_split_off_u256w_115.py
```

Crates come from crates.io or a warm cache as pinned in Cargo.lock. Nothing from the node is executed. Code is MIT.
