# RE-008-node115-l1map-from-iter-batch-26

Three more complete `L1Map::from_iter` monomorphizations in node #115 (SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), next to the nine in
RE-008-node115-staking-identity-batch-25. They were on the staking part list (address proximity only).

| Function | #115 range | Bytes | Raw-equal | Relocation fields | Non-relocation diffs | Owner (by sole caller) |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `l1map_from_iter_btree_u32_flag` | `0x3bcb350..0x3bcb547` | 503 | 478 | 7 | 0 | assets |
| `l1map_from_iter_btree_unit_64` | `0x3bcbb10..0x3bcbc78` | 360 | 325 | 10 | 0 | l1-shared |
| `l1map_from_iter_range_deque_40` | `0x3bcc710..0x3bcc837` | 295 | 257 | 11 | 0 | assets |

All three match outside their relocation fields; each relocation destination is checked against the #115 callee or
GOT slot (`verify.py`, `offline.log`). Controls in the log: 1046 byte changes, 28 destination changes and 6 source edits rejected.

## Method

`probe.rs` (MIT, no crates.io dependencies) is compiled by `verify.py` with
`rustc +1.95.0 --edition=2024 --crate-type=rlib -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Crelocation-model=pic`
through the batch-1 verifier, twice, and compared with the complete `.eh_frame` extents.
Same pattern as batch 25: collect into a `Vec`, stable sort by key, keep the last of equal keys, then a `BTreeMap` above
64 rows or a shrunk `VecDeque`. Function and type names are ours.

## Owners (observation, then inference)

`callers.py` lists the direct callers (one each):

* 0x3bcbb10 is called from 0x368904c, inside the registered l1-shared window 0x3688f90 (raw signature tracker start).
* 0x3bcb350 is called from 0x4477e33 in function 0x4477d00, which lies between the assets windows 0x4477930 and
  0x4478670 and queries the clearinghouse user IndexMap (hasher 0x4717440, find 0x3ee6740). Credited to assets.
* 0x3bcc710 is called from 0x4478a10 in function 0x44789d0 (assets part list), which works on asset maps (0x3cc5ab0).

The two assets owners rest on where the callers sit and what they touch. The callers themselves are not reconstructed.

## Reproduce

```sh
python3 research/work-items/RE-008-node115-l1map-from-iter-batch-26/verify.py
python3 research/work-items/RE-008-node115-l1map-from-iter-batch-26/callers.py
python3 tools/run_tests.py --only tests/test_l1map_from_iter_batch_26_115.py
```

## Registry update (2026-12-22)

The 0x3bcbb10 and 0x3bcc710 rows are no longer registered from this packet: while it waited to be pushed,
node115-foundation-owned-vote-collector-3bcbb10 and node115-foundation-perp-index-rows-3bcc710 (fp-foundation.json) registered the same extent. The comparison above stays as evidence;
that extent is not credited here, and this packet now registers 1 window (0x3bcb350, 503 B).
