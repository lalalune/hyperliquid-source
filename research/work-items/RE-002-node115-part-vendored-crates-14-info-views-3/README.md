RE-002-node115-part-vendored-crates-14-info-views-3
===================================================

Two node #115 functions on the vendored-crates part 14 list (issue #11389), both serde
SerializeMap::serialize_entry instances (serde_json 1.0.154 compact formatter, Vec<u8> writer) whose value is the
info-api amount type. Upstream serde code (dependency vendored-crates) instantiated over info-api types, attributed
to info-api.

| Window | Bytes | Value | Caller in node #115 (registered elsewhere, not credited here) |
|---|---:|---|---|
| 0x2ebdee0 | 604 | (Amount, Amount), written [a,b] with two calls of Amount::serialize 0x2edf980 | ActiveAssetData writer 0x2f13e00 (calls at 0x2f13ed5, 0x2f13eff: maxTradeSzs, availableToTrade) |
| 0x2ec72d0 | 670 | Option<L1Map<u64, Amount>>: null, or L1Map::serialize inlined and the loop collect_seq 0x2eac9e0 called | SpotClearinghouseState writer 0x2f0eb30 (three calls, the tokenTo* fields) |

Model (packet files)
- amount.rs: crate amount, the formatter of RE-012-info-amount-chain-115 (MIT) plus AmountView(f64) whose
  Serialize is serialize_str(&format_amount(x)) with inline(never).
- libviews.rs: module exch::amount_views appended to the trading-state encoder library
  (RE-002-node115-trading-state-encoders harness): SpotBalance, SpotClearinghouseState, ActiveAssetData and
  PerpDexLimits views, plus one collect_str user (DisplayedView).
- views.rs and views.Cargo.toml: the views crate of RE-002-node115-part-vendored-crates-14-info-views-2, unchanged.

What decided the match (scratch runs, not in offline.log)
- Without a collect_str user, format_escaped_str_contents is inlined into a 710-byte format_escaped_str, and
  Amount::serialize compiles to 141 bytes calling it. With one collect_str user the contents writer stays out of
  line, Amount::serialize compiles to the target size 227 bytes (quotes inline, contents called, as at 0x2edf980),
  and both serialize_entry bodies match. RE-012-info-amount-chain-115 needed a collect_str sibling for the same
  reason.
- The amount views in their own crate (as in info-views-2) instead of the library gave the same 141-byte result.

Not matched (still on the list)
- 0x2eac9e0 (2,673 bytes), the L1Map<u64, Amount> collect_seq called by 0x2ec72d0: this build gives 2,710 bytes
  with the same callees (Amount::serialize, the u64 writer, reserve) but more spills (the value pointer is kept on
  the stack instead of in rbx). records.json lists it as the one callee of different size.
- 0x2eb3470 (2,974 bytes), the L1Map<String, Amount> loop: 3,008 bytes here, the same kind of spill difference.

Observations (offline.log)
- Control, --plain (control edits only, no amount views): 0 of 2 match.
- --rebuild DIR --write and --rebuild DIR: 2 of 2 match, and the rebuilt bodies equal the stored ones.
- python3 packet.py: 2 functions, 1,274 bytes, 1,200 raw-equal; every byte outside the relocation fields is equal;
  4 of 4 negative controls rejected.

Limits
- Relocation fields are recorded from node #115, not linked. Field names come from the callers' strings; field types
  other than sizes and the serialized forms are stand-ins.
