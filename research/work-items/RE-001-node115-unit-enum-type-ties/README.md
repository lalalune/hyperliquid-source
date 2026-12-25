# RE-001-node115-unit-enum-type-ties: the types behind four name lists

- Component ID: staking, exchange, action-wire and dex-registry (issue #11362)
- Target release and full SHA-256: Linux x86-64 hl-node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed
- Source commit / reference commit: main `1c527ce296`, replayed on `b2093414ae` (2026-12-25)
- Claim status: direct static observation for texts, calls and name lists; the type of each list follows from them; the owner follows from the type
- Scope included: the 35 unit-enum decoders that [RE-015-node115-chain-awsname-decoders](../RE-015-node115-chain-awsname-decoders/README.md) left open. Scope excluded: new byte comparisons, gates, component inventories

## Question and result

RE-015 found which variant names each of the 35 decoders reads, but no decoder says which enum it is. `verify.py` finds a function that does, for all four lists:

| Names | Type text in #115 | Held by | Decoders | Bytes | Owner |
| --- | --- | --- | ---: | ---: | --- |
| accelerated, constitutional, ecosystem, electoral | `enum ProposalCategory` | `Proposal`, `GovProposeAction` | 10 | 5,804 | staking |
| borrow, supply, repay, withdraw | `enum BoleOperation` | `BoleAction`, `SystemBoleAction` | 10 | 5,804 | exchange |
| d, v, l, a | `enum SignatureTrackerName` | `VoteGlobalAction::SetHardPolicy` | 10 | 5,804 | action-wire |
| Na, UserDisabled, ValidatorDisabled, m | `enum DexDisabledState` | `Hip3State` | 5 | 3,089 | dex-registry |

27 windows (15,445 bytes) change owner, and two `Chain` decoders (1,394 bytes) return to constants. No window is added, and no comparison result changes.

## How a list gets its type

serde compiles each struct reader several times. One copy reads the struct from a sequence of bytes. An enum cannot be read from a byte, so that copy
calls `visit_u8` of the enum, which fails with a message built from the text "enum T". The other copies read names.

1. The text "enum T" leads to its `expecting` function (25 bytes), the vtable that holds it, the `visit_u8` that loads the vtable, and the reader that calls
   `visit_u8`. That reader also loads its own length error, "struct S with N elements".
2. Each name-list decoder leads up through library adapters to the first callers that load such a length error.

Both ways end at the same struct S. The byte reader of S has exactly one enum among the element types it can fail on, so the enum that the other
readers of S decode is T. All four types have three byte readers each, one per copy of the code in the target:

| Type | `expecting` | `visit_u8` | Byte reader of the struct |
| --- | --- | --- | --- |
| ProposalCategory | `0x24205b0` `0x3c4d830` `0x4d9c840` | `0x241c860` `0x3c319f0` `0x4e16b80` | `0x18344d0` `0x2fba770` `0x480c840` (Proposal) |
| BoleOperation | `0x26a1c90` `0x3d52900` `0x57d1ab0` | `0x269ba70` `0x3d4f2c0` `0x57cc760` | `0x180c860` `0x2f91610` `0x47e4010` (BoleAction) |
| SignatureTrackerName | `0x292d570` `0x46de310` `0x53d6950` | `0x28dc9e0` `0x46aef60` `0x53a6cf0` | `0x1870f80` `0x2ff9330` `0x48458e0` (SetHardPolicy) |
| DexDisabledState | `0x2c7ceb0` `0x44dc090` `0x5616a10` | `0x2bc4770` `0x44a0e30` `0x549f1c0` | `0x17fcbe0` `0x2f80f30` `0x47d3dc0` (Hip3State) |

30 decoders are tied this way. The other five (`0x23c1930`, `0x23c1bc0`, `0x3bd70a0`, `0x3bd7330`, `0x4d69e90`) are called only from readers of
`GovProposeAction`, which has no byte reader. They call the same name visitor function as a tied Proposal decoder (`shared` in `records.json`), so they
read the same enum.

## Owners

The rule is the one of [RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md): derived code belongs to the owner of the type.
`type-owners.tsv` gives ProposalCategory to staking, BoleOperation to exchange and DexDisabledState to dex-registry, each on basis `reviewed`. This packet
proves the types, not those three rows.

SignatureTrackerName is different. The table gives it to consensus, also `reviewed`, because its three `expecting` windows are registered there. That
cannot be the consensus code of the node crate: the enum is a field of `VoteGlobalAction`, whose source is `l1/src/action/vote_global.rs`, and the node crate
uses l1, not the reverse. The `layer` rule of `type_table.py` gives such a type to its l1 container, here action-wire. The rule could not see
this case because the decoders carried other names. Five of the ten were in action-wire already. The other five were in foundation (4) and dex-registry (1).
The owner is a lead: the enum can be defined in another l1 file.

| Move | Windows | Bytes |
| --- | ---: | ---: |
| foundation (tagged vendored-crates) to staking / exchange / action-wire / dex-registry | 5 / 4 / 4 / 3 | 8,404 |
| action-wire to staking / exchange | 5 / 4 | 5,673 |
| dex-registry to exchange / action-wire | 1 / 1 | 1,368 |

`moved-windows.tsv` of the function-owners packet keeps the old values.

This corrects [RE-001-node115-chain-decoder-owners](../RE-001-node115-chain-decoder-owners/README.md), which had named the type of `0x23c1930`
`GovCategory` and kept it in action-wire. `GovCategory` is a name of our comparison harness. The target has no such text.

## Reproduce

Python 3 with capstone 5.0.x.

```sh
P=research/work-items/RE-001-node115-unit-enum-type-ties
python3 $P/verify.py            # recompute records.json from the target
python3 tools/run_tests.py --only tests/test_unit_enum_type_ties_115.py
```

## Limits

- Only direct calls are followed.
- An element whose byte failure loads no text is not listed in `elements`. An enum always fails on a byte and always loads its text, so this cannot hide a second enum.
- The three `expecting` functions of SignatureTrackerName (25 bytes each) stay in consensus. The consensus inventory and call-target packets count them, and that component has its own reviewers.
- `type-owners.tsv` and the other generated tables of the function-owners packet are not regenerated. The new SignatureTrackerName row needs that.
- Three of the decoders are copies registered by RE-001-node115-exact-copy-registration (`0x28dca60`, `0x3d4f010`, `0x46aefe0`). That packet's records now hold the owner and the variant names, with a check, so its reruns keep them. The two `Chain` copies `0x14bcbe0` and `0x467f590` got the same entry: a rerun on 2026-12-25 had put them back to dex-registry and exchange.
- The moved windows keep the compiled source they had. Its symbol can name another enum with the same body.

## Next

Move the three SignatureTrackerName `expecting` windows with the consensus inventory, and feed `records.json` to `type_table.py` when the tables are regenerated.
