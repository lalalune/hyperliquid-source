# RE-001 node #115: two Result<SmallMap> drops with 208-byte rows (#3906)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only; nothing from the node is executed.

## Result

Two complete `.eh_frame` functions of #115, 0x2deb630 and 0x2deb700 (196 bytes each, 392 in all, 340 raw-equal before
relocation), equal the post-ThinLTO `drop_in_place::<Result<SmallMap<u64, Row<11>>, serde_json::Error>>` of this build
outside the recorded relocation fields. Both were unregistered at census time. Their callers are the SmallMap JSON
readers 0x2d687f0 and 0x2d72240 (registered by `RE-002-node115-elf-json-small-map`), where both drops were listed as
open. The verifier also requires every direct callee defined in the build to equal its #115 destination outside its own
relocation fields: `BTreeMap::drop` (0x246e490, 252 bytes) and `VecDeque::drop` (0x24fc8f0, 307 bytes) both do
(`callees_equal` = 2 in census.json). Those two callees were already registered by other packets and are not credited here.

## Method

* Observation: with the models of `RE-002-node115-elf-json-small-map` the closest drop
  (`SmallMap<String, Owner<String, 22>>`) differs only in the row stride (0xe0 against 0xd0). A 208-byte model
  `(String, Owner<String, 20>)` gives an equal drop body, but its `VecDeque::drop` (278 bytes) and `BTreeMap::drop` (261) are
  not those of #115.
* Observation: the #115 `VecDeque::drop` 0x24fc8f0 walks 0xd0-byte rows and frees, per row, a buffer with capacity at
  +0x38 and pointer at +0x40 (size cap*8) and, unless the capacity is the None niche, one at +0x60/+0x68 (size cap*32).
* Model: `(u64, Row<11>)` with `#[repr(C)] Row<N>([u64; 6], Vec<u64>, [u64; 2], Option<Vec<[u64; 4]>>, [u64; N])` in
  `pairs/src/lib.rs` (model `m_37` in models.rs). Everything else is the RE-002 harness unchanged. Only the
  `reference` build (feature `drop_by_reference`) gives the match.
* Inference: the key is 8 bytes and the value has those two vectors at those offsets. The rust-alloc label of
  0x246e490 (from another harness) names `BTreeMap<Oid, TriggerOrder<PerpMarket>>`, which is consistent but not proved here.
* Unknown: the real type names. Row is a layout stand-in; the window labels say so.

## Not matched

0x2de2430 (196 bytes, same body text, stride 0xd0) calls a different `VecDeque::drop` (0x24fe6e0) whose rows have an
out-of-line element drop (0x24b51a0); its value type is not modelled.

## Reproduction

```sh
p=research/work-items/RE-001-node115-foundation-small-map-drop-strides
bash $p/build.sh OUT
python3 $p/verify.py OUT/value/objects OUT/reference/objects
python3 -m unittest tests.test_foundation_small_map_drop_strides_115
```

`offline.log` holds two clean `--offline --locked` builds (identical object digests), the census, verification against
both builds, the callee comparison and `overlaps.py` (empty).
