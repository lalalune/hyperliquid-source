# RE-002 #11389 · Committed harnesses compared with all of node #115 `.text`, batch 03

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `foundation`.

**Question.** Earlier censuses scanned addresses below `0x3c04e80` or dropped drop glue, sysroot and harness symbols. Which uncompared
functions do the existing harnesses already reproduce when nothing is filtered?

**Result.** 196 complete functions, 92,534 bytes, 85,552 of them raw-equal. 172 were uncompared. 24 replace a partly equal
candidate, which stays as `prior_candidate`. They come from 89 distinct bodies, of which 89 are new here; the others are read from the
packet that already stores them. [sweep.tsv](sweep.tsv) lists 13 builds (0 with a build error), with the selected windows of each.

| Owner | Windows | Bytes | Raw-equal |
| --- | ---: | ---: | ---: |
| `exchange` (first-party) | 22 | 18,649 | 17,396 |
| `vendored-crates` | 43 | 16,241 | 15,005 |
| `foundation` (first-party) | 15 | 9,274 | 8,569 |
| `fees` (first-party) | 8 | 8,470 | 7,764 |
| `action-wire` (first-party) | 7 | 8,398 | 7,631 |
| `rust-core` | 64 | 6,591 | 5,794 |
| `assets` (first-party) | 9 | 5,691 | 5,358 |
| `dex-registry` (first-party) | 6 | 5,613 | 5,331 |
| `l1-shared` (first-party) | 3 | 4,319 | 4,021 |
| `risk` (first-party) | 6 | 4,128 | 3,958 |
| `orderbook` (first-party) | 3 | 2,013 | 1,899 |
| `consensus` (first-party) | 3 | 1,692 | 1,553 |
| `rust-alloc` | 7 | 1,455 | 1,273 |

Largest different functions:

- `0x4b101a0`, 4,579 bytes: `rmp_serde::decode::Deserializer<R, C>::any_inner, type not identified`
- `0x2ee2f60`, 3,414 bytes: `node115_alt_trading_action_serialize::vote_global::_::<impl serde_core::ser::Serialize for node115_alt_trading_action_serialize::vote_global::ValidatorL1VoteAction>::serialize, type name not confirmed`
- `0x1809d70`, 1,788 bytes: `<alt_state_decode::trackers::_::<impl serde_core::de::Deserialize for alt_state_decode::trackers::FeeSchedule>::deserialize::__Visitor as serde_core::de::Visitor>::visit_seq`
- `0x47d84f0`, 1,503 bytes: `<alt_state_decode::agents::_::<impl serde_core::de::Deserialize for alt_state_decode::agents::Context>::deserialize::__Visitor as serde_core::de::Visitor>::visit_seq`
- `0x1835520`, 1,479 bytes: `<alt_state_decode::trackers::_::<impl serde_core::de::Deserialize for alt_state_decode::trackers::PerpDex>::deserialize::__Visitor as serde_core::de::Visitor>::visit_seq`
- `0x2fec370`, 1,453 bytes: `<alt_state_decode::exch::_::<impl serde_core::de::Deserialize for alt_state_decode::exch::OutcomeSpec>::deserialize::__Visitor as serde_core::de::Visitor>::visit_seq`
- `0x184d5c0`, 1,438 bytes: `<alt_state_decode::exch::_::<impl serde_core::de::Deserialize for alt_state_decode::exch::AbstractionCounters>::deserialize::__Visitor as serde_core::de::Visitor>::visit_seq, type name not confirmed`
- `0x21d2530`, 1,429 bytes: `<deps_requests::types::HexData as serde_core::de::Deserialize>::deserialize, type name not confirmed`

Method, scripts and reference rules are those of [batch 01](../RE-002-node115-harness-rematch-01/README.md).

## What a label claims

Of 1,892 references, 1,575 refer to the same thing in the node, 159 to another instance of the same function, 7 to
something else, and 151 are not settled. Each record keeps them in `references` with the node address.

- Equal code does not fix a type argument. Drop glue names its type only if every reference agrees, otherwise the label says
  "type not identified" and the owner is `rust-core`.
- Harness types are stand-ins. "stand-in for node type X" means that the node passes the text "struct X with N elements" where the harness
  passes its own name. "type name not confirmed" means that no such text was found.
- First-party functions go to the component that already holds windows of that type or of that harness packet.
- "references unconfirmed" means that the function has no settled reference other than allocator and unwinding calls.
- Exception tables are not compared. No gate changes.

Not registered, by reason: claimed by another task (5), fewer than 24 literal bytes (38), harness function without a settled reference (3), not generic and a reference names something else (6), owner of the harness function unknown (3), short concrete function with an open reference (5).

## Replay

```sh
p=research/work-items/RE-002-node115-harness-rematch-03
python3 $p/census.py                                    # rechecks every stored record and reference address
python3 -m unittest tests/test_harness_rematch_115.py -v
python3 research/work-items/RE-002-node115-harness-rematch-01/rematch/sweep.py work/rematch UNITS HARNESS...   # rows of sweep.tsv
python3 $p/census.py --select 'work/rematch/*.pkl'      # selects from new builds; registered functions are skipped
```

Output: [offline.log](offline.log). Next step: the open references, and the functions listed above as not registered.

## Owner correction (2026-12-19, risk lead, #3916)

The six `alt_state_decode::exch::RateCurve` `visit_seq` windows (0x1813e00, 0x182a150, 0x2f98dc0, 0x2faff20, 0x47eb610,
0x4803630; 3,690 B, 3,558 raw-equal) move from `risk` to `exchange`. `RateCurve` is the borrow-lend reserve rate curve
(fields min_rate, max_rate, kink_rate, kink_utilization; `Reserve.yearly_rate_curve`), and the reviewed RE-001 type table
(`research/work-items/RE-001-node115-function-owners/type-owners.tsv`) gives it to `component:exchange` from its three
`expecting` windows. Bytes, bodies and window ids are unchanged; only `component` in census.json and the shard changed.
`census.py` reverifies all 196 records after the change (offline.log).
