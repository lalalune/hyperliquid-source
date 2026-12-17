# RE-002 #11389 · Committed harnesses compared with all of node #115 `.text`, batch 01

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `foundation`.

**Question.** Earlier censuses scanned addresses below `0x3c04e80` or dropped drop glue, sysroot and harness symbols. Which uncompared
functions do the existing harnesses already reproduce when nothing is filtered?

**Result.** 641 complete functions, 238,293 bytes, 216,478 of them raw-equal. 504 were uncompared. 137 replace a partly equal
candidate, which stays as `prior_candidate`. They come from 241 distinct bodies, of which 208 are new here; the others are read from the
packet that already stores them. [sweep.tsv](sweep.tsv) lists 49 builds (4 with a build error), with the selected windows of each.

| Owner | Windows | Bytes | Raw-equal |
| --- | ---: | ---: | ---: |
| `vendored-crates` | 106 | 92,528 | 85,878 |
| `foundation` (first-party) | 145 | 80,556 | 72,783 |
| `rust-core` | 318 | 28,593 | 25,169 |
| `action-wire` (first-party) | 19 | 17,274 | 15,260 |
| `staking` (first-party) | 9 | 7,968 | 7,175 |
| `rust-alloc` | 21 | 3,940 | 3,673 |
| `rust-std` | 14 | 3,470 | 3,025 |
| `orderbook` (first-party) | 2 | 1,658 | 1,476 |
| `assets` (first-party) | 2 | 1,566 | 1,373 |
| `vaults` (first-party) | 2 | 452 | 402 |
| `exchange` (first-party) | 3 | 288 | 264 |

Largest different functions:

- `0x1e62bf0`, 6,478 bytes: `<&mut serde_json::de::Deserializer<R> as serde_core::de::Deserializer>::deserialize_struct`
- `0x1941ce0`, 3,567 bytes: `rmp_serde::decode::Deserializer<R, C>::any_inner, type not identified`
- `0x2884a70`, 2,092 bytes: `<deps_requests::outcome::_::<impl serde_core::de::Deserialize for deps_requests::outcome::OutcomeDeployOperation>::deserialize::__Visitor as serde_core::de::Visitor>::visit_enum, type name not confirmed`
- `0x18344d0`, 1,791 bytes: `<alt_state_decode::_::<impl serde_core::de::Deserialize for alt_state_decode::Proposal>::deserialize::__Visitor as serde_core::de::Visitor>::visit_seq`
- `0x25dfb60`, 1,705 bytes: `alt_trading_json_w2::spot_qty::_::<impl serde_core::de::Deserialize for alt_trading_json_w2::spot_qty::Sz>::deserialize, type name not confirmed`
- `0x52e7960`, 1,678 bytes: `<&mut rmp_serde::encode::Serializer<W, C> as serde_core::ser::Serializer>::collect_seq`
- `0x28e5360`, 1,629 bytes: `alt_trading_json_w2::votes::_::<impl serde_core::de::Deserialize for alt_trading_json_w2::votes::SetBole>::deserialize, type name not confirmed`
- `0x434eb30`, 1,374 bytes: `alt_trading_json_w2::exch::_::<impl serde_core::de::Deserialize for alt_trading_json_w2::exch::Share>::deserialize, type name not confirmed`

## Method

1. `rematch/sweep.py` builds a committed harness from its own lockfile with rustc 1.95.0, opt-level 3, thin LTO, overflow checks and the
   given number of codegen units. It reads the objects after ThinLTO. Nothing that is compiled is run. Rows with `units` = `native` were built
   by the driver of `RE-002-node115-unwind-comparison` with the profile of the harness.
2. `rematch/match.py` compares each compiled function with every node function of the same length that is uncompared or only partly equal.
   No address range and no symbol filter applies. All bytes outside four-byte relocation fields (and psABI linker relaxations) must be equal.
3. It then resolves every relocation in the node and compares what both sides refer to: the code of a callee, strings, tables, switch tables and
   panic locations. If several compiled bodies fit, `rematch/pick.py` takes the one whose references agree best.
4. `rematch/packet.py` writes, rechecks and registers the records.

## What a label claims

Of 5,789 references, 3,974 refer to the same thing in the node, 288 to another instance of the same function, 94 to
something else, and 1,433 are not settled. Each record keeps them in `references` with the node address.

- Equal code does not fix a type argument. Drop glue names its type only if every reference agrees, otherwise the label says
  "type not identified" and the owner is `rust-core`.
- Harness types are stand-ins. "stand-in for node type X" means that the node passes the text "struct X with N elements" where the harness
  passes its own name. "type name not confirmed" means that no such text was found.
- First-party functions go to the component that already holds windows of that type or of that harness packet.
- "references unconfirmed" means that the function has no settled reference other than allocator and unwinding calls.
- Exception tables are not compared. No gate changes.

Not registered, by reason: claimed by another task (2), fewer than 24 literal bytes (40), not generic and a reference names something else (55), owner of the harness function unknown (3), short concrete function with an open reference (6).

## Replay

```sh
p=research/work-items/RE-002-node115-harness-rematch-01
python3 $p/census.py                                    # rechecks every stored record and reference address
python3 -m unittest tests/test_harness_rematch_115.py -v
python3 research/work-items/RE-002-node115-harness-rematch-01/rematch/sweep.py work/rematch UNITS HARNESS...   # rows of sweep.tsv
python3 $p/census.py --select 'work/rematch/*.pkl'      # selects from new builds; registered functions are skipped
```

Output: [offline.log](offline.log). Next step: the open references, and the functions listed above as not registered.
