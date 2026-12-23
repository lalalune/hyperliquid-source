RE-002-node115-part-vendored-crates-14-encoder-types
====================================================

Four node #115 functions on the vendored-crates part 14 list (issue #11389): the `Serialize` impl of the
orderbook type `OpenOrderTracker` for one rmp-serde form and the serde_json PrettyFormatter, in two copies
each. A third form (the 222-byte rmp-serde writer at 0x2d172c0 and 0x517e770) matched in an earlier search with this build (not retained in offline.log),
but it is already registered from source by RE-006-i3915-tracker-writers, so this packet leaves it out
(plan.json `already_registered`). They come from the trading-state encoder library of RE-002-node115-trading-state-encoders, built with
two edits (plan.json `edit`):

1. `OpenOrderTracker.user_to_data` keeps its field name. The library renamed it to `u`. In #115 the key
   literal is `user_to_data` (12 bytes at 0x616a4c, loaded with length 12 at 0x2d170b4 and 0x2d17331), the
   same bytes that precede the expected string `struct OpenOrderTracker with 1 element` of the reader
   (RE-006-open-orders-1a90990).
2. `SeqMap::serialize` passes the map by reference, `s.collect_seq(&self.0)`, instead of `self.0.iter()`.
   In #115 the JSON writer at 0x2d17060 calls the PrettyFormatter `collect_seq` at 0x25703f0 with the map
   pointer (`mov rsi, rbx` at 0x2d17103), and that callee reads the entries pointer and length itself
   (`[rsi+8]`, `[rsi+0x10]`, stride 0x70 at 0x257044d). With `iter()` the caller builds the slice bounds
   (`imul rdx, [rbx+0x10], 0x70`) and the body differs.

Observations (offline.log)
- Control, `--plain` (the library unchanged): none of the 4 targets matches.
- `python3 packet.py --rebuild DIR` with both edits: 4 of 4 targets match, and the rebuilt bodies equal the
  stored ones.
- `python3 packet.py`: 4 functions, 1900 bytes, 1749 raw-equal, from 2 compiled bodies. Every byte outside
  the relocation fields is equal. 4 of 4 negative controls are rejected.
- Callee sizes: 20 equal, 2 different; each window with a differing callee size says so in its label.

| Address | Size | Serializer | Copy |
|---|---:|---|---|
| 0x2d17060, 0x517e510 | 607 | serde_json PrettyFormatter | same body |
| 0x2d16f00, 0x517e3b0 | 343 | rmp-serde | same body |

The component is orderbook, from RE-002-node115-trading-state-encoders/components.json.

Method and limits
- A first search over all 164 uncompared functions of the part list with the same build matched these
  6 only (the 4 here and the 2 already registered; that first search log is not retained). A first attempt that also appended a risk model (`BoleAccountHealth`,
  `BoleHealthStatus`) matched nothing for it: in #115 `BoleHealthStatus::serialize` (0x2edeef0) stays out of
  line although it has one caller (0x2ebee6d), while that build inlined it into the 474-byte
  `serialize_entry` (0x2ebed90 in #115). That model is not part of this packet.
- The `SeqMap` edit is established for this field only. This packet does not test the other `SeqMap`
  users of the library and makes no claim about them.
- Relocation fields are recorded from #115, not linked.

Rebuild after upstream harness change (2026-12-23)
- 891efa0788 changed the shared encoder harness (SeqMap through indexmap serde_seq; two LevelSummary roots removed), so
  the plan edit for SeqMap no longer applied. plan.json now carries two edits that restore the earlier harness text.
  The rebuild with them gives the stored bodies again (last entry of offline.log).
