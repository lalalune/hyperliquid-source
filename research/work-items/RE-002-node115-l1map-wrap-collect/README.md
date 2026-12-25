# RE-002 #11390: L1Map into_iter().map(..).collect() for the BookUserState read converter (4 copies)

Node #115, artifacts/node/115/hl-node, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component orderbook, dependency rust-alloc (the code is the std `Vec` collector instantiated for orderbook types).
Static analysis and own rustc 1.95.0 builds only.

## Result

Four complete `.eh_frame` functions of shape 9184204954 equal one compiled function outside their 36
relocation fields (relocation-qualified); 6,047 of 6,572 bytes are raw-equal (census.json). Every relocation
field reaches the callee the compiled function names (census.py CHECKS; relocation symbols at the end of offline.log).

| #115 extent | Bytes | Caller (L1Map::from_iter) | IntoIter drop |
| --- | ---: | --- | --- |
| 0x3db33f0..0x3db3a5b | 1,643 | 0x3bcc2e0 | 0x3d8dfd0 |
| 0x3dbedf0..0x3dbf45b | 1,643 | 0x3bcc180 | 0x3d8e0e0 |
| 0x5b7ece0..0x5b7f34b | 1,643 | 0x4d55220 | 0x5b1c180 |
| 0x5b931c0..0x5b9382b | 1,643 | 0x4d54d50 | 0x5b1c290 |

## Observations

- The function reads a 72-byte iterator: tag 2 in the first word selects a `VecDeque` ring of 0xd0-byte
  entries (cap, ptr, head, len at +8..+0x20), otherwise a B-tree `IntoIter` (length at +0x40) advanced by
  `IntoIter::dying_next` (0x390c820 / 0x51da750). The value stride in the B-tree leaf is 0xc8 (200 bytes).
- Each item is written as a 0xe0-byte row: key, the constant 2, then the 200-byte value. A first value word
  equal to 2 ends the loop (the `Option` niche).
- Initial capacity is max(4, size_hint + 1); growth goes through `do_reserve_and_handle` (0x43bd910 / 0x5963a10)
  with element size 0xe0 and align 8.
- The four callers are the registered `L1Map::from_iter` windows of RE-008-node115-staking-identity-batch-25
  (0x3bcc180, 0x3bcc2e0) and their differing-callee copies (0x4d54d50, 0x4d55220). Those are called by the
  BookUserState read converters 0x3877250 / 0x3877390 (RE-006-book-convert-3877250), so the owner is orderbook.

## Source

`ext/src/lib.rs` is the node's hybrid map with its by-value iterator as in RE-010-i3912-l1map-iterator-drops,
plus a delegating `size_hint` (the collector uses it) and the `L1Map::from_iter` of the staking batch-25 probe.
`app/src/main.rs` collects `m.into_iter().map(|(k, v)| (k, Wrap::C(v)))` into `L1Map<u64, Wrap>`.

## Inferences and unknowns

- `Val` (200 bytes: Option<u64>, [u64; 4], Vec<u64>, [u64; 2], Option<Vec<[u64; 4]>>, [u64; 11]) and `Wrap`
  (216 bytes, tag 2 = the variant holding `Val`) are layout models taken from the freeing code and the drop glue
  0x3d84190 / 0x2309030. The real type and variant names (probably a legacy order record wrapped into the
  current order enum) are not recovered.
- The two copies in each half differ only in the IntoIter drop callee, so the node has two distinct value types
  with this layout (spot and perp, per RE-006-book-convert-3877250); this build has one.

## Reproduce

    research/work-items/RE-002-node115-l1map-wrap-collect/build.sh $TMPDIR/wb
    python3 research/work-items/RE-002-node115-l1map-wrap-collect/census.py --write $TMPDIR/wb/a $TMPDIR/wb/b
    python3 research/work-items/RE-002-node115-l1map-wrap-collect/census.py
    research/work-items/RE-002-node115-l1map-wrap-collect/sweep.sh $TMPDIR/sw 1 2 4 8 16

Codegen units 4, 8 and 16 give the same 1,643-byte body; 2 gives 1,587 bytes and 1 inlines it (offline.log).
