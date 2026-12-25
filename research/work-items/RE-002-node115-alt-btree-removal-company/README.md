# RE-002 node 115: B-tree bulk_push bodies that match only with a removal caller

Issue #11390. Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result: 3 windows, 5,060 bytes, equal outside relocation fields (4,784 raw-equal bytes); every relocation operand
passes the operand check of `RE-008-alt-state-decoders/census.py`.** All three are sysroot code:
`NodeRef::bulk_push` from `alloc::collections::btree::append`, reached from `BTreeMap::from_iter` in `L1Map`
decoding. They are registered with dependency `rust-alloc` under component `foundation`: no first-party credit. This
packet closes no gate.

| Window | Bytes | Function |
| --- | ---: | --- |
| 0x1d3e0d0 | 1,673 | `bulk_push` for `BTreeMap<bridge::EthEventId, UniqueKeyState<UserUsd, Validator, CValidator, ()>>` |
| 0x4cc6a70 | 1,673 | same body, second copy in another crate of the node |
| 0x35479c0 | 1,714 | `bulk_push` for `BTreeMap<User, agents::MultiSigSigners>` |

## Observations

Raw commands and outputs are in `offline.log`.

- The harness of `RE-008-alt-global-votes` already builds these key and value types and the
  `DedupSortedIter::next` the node calls from 0x1d3e0d0 (0x266fd60, registered there). Its `bulk_push` bodies are
  2,667 B and 2,439 B: `bulk_steal_left` is inlined into them, as `control.py` on that build shows.
- In the node, 0x1d3e0d0 calls `bulk_steal_left` 0x1cbaae0 as a separate function. That function has a second
  caller, 0x1d5aa30, which also calls `bulk_steal_right` 0x1cc29b0 and is called from 0x1d604d0,
  `remove_kv_tracking`: the node removes entries from this map.
- The harness here is the global-votes harness with two additions and nothing else changed:
  `bridge::rm_eth`, a `BTreeMap::remove` on the deposit-vote map, and `tree_pop`, a `pop_first` on every large
  `L1Map` tree behind a `black_box` false test. With them `bulk_steal_left` stays a separate function and the three
  `bulk_push` bodies equal those of the node.

## Inference

The size of a node `bulk_push` depends on whether the same crate also removes from the map: removal gives
`bulk_steal_left` a second caller and LLVM no longer inlines it. Other unmatched `bulk_push` shapes may need the same
company. This is a probe-build fact, not a statement about which node functions remove from which maps beyond
0x1d604d0.

## Unknowns

- `tree_pop` adds removal to every map of the harness. Only the three windows above are new matches; no other
  window was checked to need it. The source of the removal in the node, the first-party function that calls it, is
  not reconstructed.

## Reproduce

The commands and outputs are in `offline.log`: build `harness` with `cargo +1.95.0 build --release --offline --locked`,
`CARGO_TARGET_DIR` of your choice and `RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"`, then run
`census.py --packet` this directory `--verify --rebuild` on `$CARGO_TARGET_DIR/release/deps`, `control.py` on the
same directory, and `python3 tools/run_tests.py --only tests/test_alt_btree_removal_company_115.py`.
