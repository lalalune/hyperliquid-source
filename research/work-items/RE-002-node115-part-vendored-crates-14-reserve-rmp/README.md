RE-002-node115-part-vendored-crates-14-reserve-rmp
==================================================

Six node #115 functions on the vendored-crates part 14 list (issue #11389): the two rmp-serde `Serialize`
writers of the exchange type `Reserve`, in three copies each (0x2bbdba0, 0x369e6a0, 0x5a09b00: 934 bytes;
0x2bbe3a0, 0x369e0d0, 0x5a09530: 1473 bytes). They come from the trading-state encoder library of
RE-002-node115-trading-state-encoders, built with six edits (plan.json `edit`):

1. to 4. The edits of RE-002-node115-part-vendored-crates-14-reserve-json (`OpenOrderTracker.user_to_data`
   name, `SeqMap` by reference, `Reserve.y` and `Reserve.v` without `skip_serializing_if`). That packet
   registers the serde_json writers of `Reserve` (0x2bbdf50, 0x369dc80, 0x5a09eb0); this one lists them as
   `already_registered`.
5. `UsdcPxPriv` (the inner newtype of `UsdcPx`) is `#[serde(transparent)]`. In #115 the `o` field writer of
   the 934-byte form (0x2ce6710, called at 0x2bbde9a) receives the price value (`mov rdx, [r15+0x10]` at
   0x2bbde8e) and calls `rmp::encode::write_uint` (0x25e9c70) itself. With the library's plain newtype the
   field writer gets a pointer and tail-calls `serialize_newtype_struct` with the name `UsdcPxPriv`.
   MessagePack and JSON output are the same either way; the attribute is the source form that gives this
   code, and other source forms with the same effect are not excluded.
6. `LegMap` serializes under the newtype name `SideMap`. In #115 the `l` field passes the 7-byte name
   `SideMap` (0x5ea8db, `mov ecx, 7` at 0x2bbde3a) to `serialize_newtype_struct` (0x22722c0); the library
   passed `LegMap` (6 bytes). The packet uses `#[serde(rename = "SideMap")]` on `LegMap`.

Observations (offline.log)
- Control, `--plain` (edits 1 to 4 only): none of the 6 targets matches.
- `python3 packet.py --rebuild DIR --write` and `--rebuild DIR`: 6 of 6 targets match, and the rebuilt
  bodies equal the stored ones.
- `python3 packet.py`: 6 functions, 7221 bytes, 6609 raw-equal, from 2 compiled bodies. Every byte outside
  the relocation fields is equal. 4 of 4 negative controls are rejected.
- Callee sizes: 90 equal, 36 different; each window with a differing callee size says so in its label.

The component is exchange, from RE-002-node115-trading-state-encoders/components.json.

Method and limits
- Edits 5 and 6 are established for these writers only. This packet does not test other users of `UsdcPx`
  or `LegMap` in the library.
- Relocation fields are recorded from #115, not linked.

Rebuild after upstream harness change (2026-12-23)
- 891efa0788 changed the shared encoder harness (SeqMap through indexmap serde_seq; two LevelSummary roots removed), so
  the plan edit for SeqMap no longer applied. plan.json now carries two edits that restore the earlier harness text.
  The rebuild with them gives the stored bodies again (last entry of offline.log).
