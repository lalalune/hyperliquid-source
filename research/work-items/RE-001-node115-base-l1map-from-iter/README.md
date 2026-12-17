# `L1Map::from_iter`: 29 complete functions in node 115

- Target: Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `foundation` (allocated from the uncompared list of exchange, #3919)
- Question: which source gives the uncompared map constructors at `0x2cfb5e0..0x2cfe0fc` and `0x4d541f0..0x4d563fc`?

## Result

`probe.rs` gives 19 distinct functions that equal 29 complete #115 FDEs (17,942 bytes) outside the
relocation fields: 25 copies of `L1Map::from_iter` and 4 copies of two standard-library helpers
(BTreeMap `bulk_push`, `insertion_sort_shift_left`). It also reproduces nine windows that the exact-copy
shards (#11355) already register; they are not claimed here. No body is raw-equal, because the
probe is not linked at the node addresses. `offline.log` has the exact counts.

## Observations

- Each constructor collects the pairs, sorts them by key, keeps the last pair of equal keys and stores at
  most 64 pairs in a `VecDeque`, or a `BTreeMap` above that. The algorithm was recovered earlier in
  `RE-008-node115-staking-identity-batch-25`; the new part is the set of instances below and the build model.
- An rlib linked into an executable with thin LTO reproduces the node bodies that allocate inline. A plain
  rlib build keeps a call to `__rust_no_alloc_shim_is_unstable_v2`, which #115 does not have.
- The 16-byte key at `0x2cfbdd0` and `0x4d546c0` is compared as a byte slice. A derived `PartialEq` on
  `[u8; 16]` gives the same size and another block order, and does not match.
- `verify.py` decodes every destination from #115. Where the probe defines the callee too, `records.json`
  says in `callee_equal` whether #115 has that same body at the destination.

## Inference

- The binary names `base/src/l1_map/entry.rs`, so the generic map belongs to `foundation`. Direct callers are
  in exchange, orderbook, consensus, action and asset code; they only choose the types.
- Keys, values and iterators are layout representatives. `callee_equal: false` marks callees for which the
  representative is not the node type. The iterators (`Words`) are opaque, so their collect functions differ.
- `0x2cfcf00`, `0x2cfdc90` and `0x2cfb5e0` use a `Box<str>` key here. Their deduplication callees compare
  24-byte `String`-like keys, so the node key is probably `String`. A `String` key gives the two cleanup
  blocks in the other order in our build. These three windows show the shape of the function, not its types.

## Not established

- Value and iterator types, and the callees marked `false`.
- `0x2cfddf0` (780 bytes) differs from the 764-byte sibling `0x4d56100`.
- `0x2cfbc70`, `0x2cfcad0` and their copies (346 bytes) differ only in the cleanup blocks.

## Reproduce

    python3 research/work-items/RE-001-node115-base-l1map-from-iter/verify.py
    python3 research/work-items/RE-001-node115-base-l1map-from-iter/verify.py --static
