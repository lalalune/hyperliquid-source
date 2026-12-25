# RE-001 node #115: SeqMap<User, AbstractionCounters> duplicate-key visitors (foundation-p07, #3906)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only; nothing from the node is executed.

## Result

Three complete `.eh_frame` functions of #115 (2,850 bytes, 2,541 raw-equal before relocation) equal post-ThinLTO bodies of
`Pairs::visit_seq` of the duplicate-rejecting map `SeqMap<User, AbstractionCounters>`. This packet registers two of them
(0x4707bf0, 0x47027b0: 2,070 bytes, 1,848 raw-equal). The JSON visitor 0x46fefd0 also comes out of this build, but main
already registers that extent from another compiled rebuild (`node115-harness-rematch-06-46fefd0`), so the census skips
it (already registered; not credited here):

| Start | Bytes | Reader | #115 caller |
|---|---:|---|---|
| 0x46fefd0 | 780 | serde_json StrRead pair sequence | deserialize_seq 0x3fd0ce0 |
| 0x4707bf0 | 1,010 | rmp_serde pair sequence (element: any_inner::<TupleVisitor<User, AbstractionCounters>> 0x314aed0) | rmp any_inner 0x3292600 |
| 0x47027b0 | 1,060 | rmp_serde bin bytes read as a sequence (element via visit_u8 0x3808b10) | rmp any_inner 0x3292600 |

Every byte outside the recorded relocation fields is equal (TLS `GOTTPOFF` fields of `RandomState::new()` compared with
the psABI IE-to-LE relaxation). Two independent builds give the same objects (offline.log). 0x4707bf0 and 0x47027b0 were
unregistered on main when the census was rerun (offline.log, second section).

## What made them match

* Observation: all three call one out-of-line `IndexMap::insert_full` at 0x47154f0 (its only three callers), which itself
  hashes the key inline (DefaultHasher 0x45927a0) and calls `IndexMapCore::insert_full` 0x3ecb420. So one
  monomorphization `IndexMap<User, V>` serves the JSON visitor 0x46fefd0 (earlier modelled as `SeqMap<User, UacRow>`) and
  the two MessagePack visitors, whose element reader 0x314aed0 is registered (RE-008-node115-vendored-p02-decoders) as
  `TupleVisitor<User, exch::AbstractionCounters>`. All three size the pair at 224 bytes (`min(hint, 0x1249)`, bucket
  stride 0xe8), matching RE-008-fam-a-order-decoders' note that `uac` is a sequenced map with 0xe8-byte entries.
* Change: harness of RE-001-node115-foundation-p07-dupkey-rmp-hip3 plus a JSON-only reader `UacJ { uac:
  SeqMap<User, AbstractionCounters> }` (`read_s` in `jsonx.rs`), so `insert_full` gets the same three callers, and
  WITHOUT a never-inlined lookup for this map. With the lookup (the device that made the dupkey-json visitors match),
  `IndexMap::hash` is called out of line, `insert_full` shrinks and is inlined into the visitors (0.97, longer
  bodies). `UacJ` and `ExtraMapsR` are build devices, not claims about #115 struct names.

## Not closed

* The compiled `insert_full` here is 393 bytes against 390 at 0x47154f0 (near.py, offline.log); not registered here.
* Other open SeqMap visitors: near.py scores in offline.log.

## Reproduce

```
bash research/work-items/RE-001-node115-foundation-p07-dupkey-abstraction-counters/build.sh $TMPDIR/ac
python3 research/work-items/RE-001-node115-foundation-p07-dupkey-abstraction-counters/verify.py --rebuild $TMPDIR/ac/objects --self-test
```
