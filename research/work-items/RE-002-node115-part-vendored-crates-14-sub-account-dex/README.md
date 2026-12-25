RE-002-node115-part-vendored-crates-14-sub-account-dex
======================================================

One node #115 function on the vendored-crates part 14 list (issue #11389) is registered here: 0x2eaefc0. It is
upstream serde code (dependency vendored-crates) instantiated over an info-api type and attributed to info-api.
Its caller 0x2ec1920 is listed for context; it was registered from source meanwhile by
RE-002-i11389-pretty-halfs-entry (node115-i11389-halfs-2ec1920) and is not registered again here.

| Target | Bytes | Function | Caller in #115 |
| --- | ---: | --- | --- |
| 0x2ec1920 | 590 | serde_json `SerializeMap::serialize_entry`, entry `dexToClearinghouseState` | SubAccount writer 0x2f13750 (call 0x2f1382e, key at 0x6441f0) |
| 0x2eaefc0 | 3,022 | `Serializer::collect_seq` over the L1Map entries, `[[dex, state],...]` | 0x2ec1920 (call 0x2ec1a99) |

The serialize_entry 0x2ec1920, the SubAccount writer 0x2f13750 and the state writer 0x2f13fb0 (ClearinghouseStateApi) are registered already
(fp-info-api.json, fp-risk.json) and are not credited here.

Type model, read from node #115:
- 0x2eaefc0 indexes the ring with a divide by 136 (`shr 3` and `imul 0xf0f0f0f0f0f0f0f1` at 0x2eaeff9..0x2eaf017),
  writes the key as a JSON string (0x2ecabd0) and passes the value to 0x2f13fb0. Tree values are at
  node `+0x70*i` (`imul 0x70` at 0x2eaf343) and String keys at node `+0x4d8`. So the map is
  `L1Map<String, V>` with a 112-byte V.
- 0x2f13fb0 writes marginSummary (+0x18) and crossMarginSummary (+0x38) through 0x2ec59e0,
  crossMaintenanceMarginUsed (+0x58) and withdrawable (+0x60) through 0x2ebfd30, assetPositions through the
  wrapper 0x2f15e40, and time through 0x2ebf720. The model `ClearinghouseStateView` has these fields with
  stand-in types (two 32-byte summaries, two f64, a Vec, a u64), 112 bytes in all. The field types do not
  enter these windows beyond the size; the state writer is a separate call.

Build: the trading-state encoder library of RE-002-node115-trading-state-encoders with the edits of
RE-002-node115-part-vendored-crates-14-reserve-rmp, plus `SubAccountView` (name, subAccountUser, master,
dexToClearinghouseState) and the views above appended to `l/src/exch.rs` and given to the serializers with
`all::<SubAccountView>()`; 16 codegen units. Two further edits undo harness changes made upstream in
891efa0788 (SeqMap through `indexmap::map::serde_seq`, two `LevelSummary` roots removed), so that the base
library is the one the earlier part 14 packets were built from.

Observations (offline.log)
- Control, `--plain` (control edits only, no sub-account model): 0x2eaefc0 does not match. (In the first run, which
  also targeted 0x2ec1920, the control matched 0x2ec1920 as well: that body does not depend on the value type.
  That run is kept as offline-first.log.)
- `--rebuild DIR --write` and `--rebuild DIR`: 1 of 1 matches, and the rebuilt body equal the stored ones.
- `python3 packet.py`: 1 function, 3,022 bytes, 2,939 raw-equal; every byte outside the relocation fields is
  equal; callee sizes 17 equal, 0 different; 3 of 3 negative controls rejected (the fourth control of the
  earlier part 14 packets damages a rodata constant, which this function does not have; packet.py skips it).

Limits
- Relocation fields are recorded from node #115, not linked.
