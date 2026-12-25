# RE-005 #3912 · Five more Action destructors and the Hip3StarOperation destructor

Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Question: [RE-005-node115-action-drop-partitions](../RE-005-node115-action-drop-partitions/README.md) left five differently
compiled drop glues of the trading Action enum open, and [RE-005-i3912-hip3-star-drop-inlined](../RE-005-i3912-hip3-star-drop-inlined/README.md)
one of Hip3StarOperation. What separates them from the ones already rebuilt?

## Result

| FDE extent | Type | Bytes | Units | Configuration | Raw equal | Fixed bytes |
|---|---|---:|---:|---|---:|---:|
| 0x2309b80..0x230ac12 | Action | 4,242 | 6 | `builder` | 3,799 | 3,758/3,758 |
| 0x230dfa0..0x230e0bd | Hip3StarOperation | 285 | 6 | `builder`, same object | 259 | 257/257 |
| 0x2c97a00..0x2c98a60 | Action | 4,192 | 7 | `payloads-7` | 3,734 | 3,716/3,716 |
| 0x3d8e910..0x3d8fa1d | Action | 4,365 | 7 | `raw` | 3,907 | 3,881/3,881 |
| 0x5632f20..0x563403b | Action | 4,379 | 8 | `payloads-8` | 3,994 | 3,883/3,883 |
| 0x5b1d0f0..0x5b1e25c | Action | 4,460 | 7 | `raw-set` | 4,067 | 3,976/3,976 |

21,923 bytes. Every byte outside a relocation field is equal, and so are CIE, CFI, exception tables and all jump tables. The type definitions
are those of the earlier packet, unchanged; only the codegen units and the destructors with another user differ. 0x2309b80 is the only caller of
0x230dfa0 (a tail call), and one object of one build gives both bodies.

## What selects a variant (observations on the rebuild)

- `payloads-*`: UnvalidatedAnnotation, SendAssetAction, Hip3StarProxyOperation, RegisterAssetRequest and RegisterAssetRequest2 each have another user of
  their destructor, so they stay calls. The two register arms then become identical and are merged. The targets call bodies of
  189, 135, 190 and 48 bytes there, which equal the ones of these types.
- `raw*`: `alloc::raw_vec` is a unit of its own (inflated by `RawVec::grow_one` for 150 element sizes in `holder.rs`), while `alloc::vec` stays with
  Action. A capacity test of an `Option<Vec<_>>` then stays two tests, because `RawVec::drop` is inlined only after import. A user of
  `<Vec<price map> as Drop>::drop` in another unit (`holder::hold`) keeps that call out of line.
  0x3d8e910 differs from 0x5b1d0f0 only in the set of assets of NetChildVaultPositions: no second user of its owned iterator.
- `builder`: the destructors of OrderBuilderInfo and Option<OrderBuilderInfo> have another user in Action's unit. Only then the `Order` arm of
  both functions tests the capacity of the builder's vector separately for None and for zero, as the target does.

Which node functions are these other users is unknown. `holder.rs`, the weights and the unit counts are build devices.

## Limits

- Callees are recorded, not claimed. offline.log lists those that differ from the callee of the same build: stand-in map value types and
  other compiled variants of the OutcomeDeployOperation destructor (1,013 bytes against 1,189).
- Two calls of 0x3d8e910 go to 0x3930d60, 14 fixed bytes from the BTreeMap destructor of the build (stand-in value type).
- A destructor shows layout, not names. The names come from `src/node115-alt-trading-action-deserialize`.
- Still open: 0x38f74f0 and 0x51c1f00 (their price-map destructor is a call and the BTreeMap destructors are expanded), 0x2ab23d0 (not part of this packet).
- Final placement and whole-ELF identity are open. No gate changes.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, pyelftools 0.33, from the repository root with fresh directories under work/.
Nothing is executed except the compiler; `true` stands in for the linker.

```sh
p=research/work-items/RE-005-i3912-action-drop-units-2
bash research/work-items/RE-005-i3912-action-u8/build.sh work/act0 work/actdeps
for x in a b; do bash $p/run.sh work/adu$x- work/actdeps; python3 -B $p/check.py --build work/adu$x-; done
python3 -B $p/check.py | cmp - $p/offline.log
(cd $p && sha256sum -c MANIFEST.sha256)
```

Two builds in different directories gave the same comparison.json and bodies.bin. Controls: without the builder destructors the same six units give 4,226 and 277
bytes, without the raw_vec weight 4,219; no control has the length of any target. Each body matches only its own address; changed bytes outside
relocation fields, a short body and reversed jump tables are rejected.
