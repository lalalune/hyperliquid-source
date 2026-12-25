# RE-001: owner moves from the four function lists (issues 3911, 3912, 3913, 3917)

- Components: `transport`, `action-wire`, `fees` and `bridge`, and the components that rows move to or come from. No gate changes. Part of #3911, #3912, #3913, #3917.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Question: the function lists decided from the binary ([action-wire](../RE-010-node115-action-wire-binary-inventory/README.md),
  [fees](../RE-004-node115-fees-binary-inventory/README.md), [bridge](../RE-011-i3917-bridge-binary-inventory/README.md),
  [transport](../RE-012-i3911-transport-binary-inventory/README.md)) count functions that the registry gives to another owner. Which rows move, and to whom?
- Only `component` and `dependency` of registry rows change. No body, relocation or label changes, and nothing is matched here.

## Result

[moves.tsv](moves.tsv) has one row for each of 1,485 functions: extent, old and new owner and tag, evidence, source of the decision.

| Verdict | Functions |
| --- | ---: |
| moved | **1,323** |
| left out: foundation, assets, vaults, l1-shared or staking is involved and nobody ruled on the row | 79 |
| refused: a ruling, a library tag that stays, or evidence that is only a neighbour | 83 |

| To | From |
| --- | --- |
| action-wire: **1091** | foundation/vendored-crates 572, action-wire/vendored-crates 206, risk 79, orderbook 42, exchange 37, staking 23, bridge 22, assets 21, fees 21, dex-registry 16, evm 15, foundation 14, consensus 12, abci 8, node-runtime 3 |
| fees: **86** | foundation/vendored-crates 47, fees/vendored-crates 21, foundation 18 |
| bridge: **59** | action-wire 16, exchange 14, l1-shared 12, foundation 10, consensus 4, bridge/vendored-crates 3 |
| orderbook: **30** | fees 13, foundation/vendored-crates 11, action-wire 6 |
| staking: **14** | bridge 11, action-wire 3 |
| exchange: **12** | action-wire 5, abci 3, fees 2, staking 2 |
| foundation: **10** | transport 10 |
| risk: **8** | action-wire 8 |
| l1-shared: **5** | bridge 5 |
| evm: **3** | bridge 3 |
| foundation/vendored-crates: **2** | bridge 1, l1-shared 1 |
| transport: **2** | foundation/vendored-crates 1, transport/vendored-crates 1 |
| abci: **1** | bridge 1 |

| List | Functions before | after | raw-equal | equal outside relocation fields |
| --- | ---: | ---: | ---: | ---: |
| action-wire | 5,885 | 5,919 | 5,674 | 239 |
| fees | 562 | 487 | 440 | 46 |
| bridge | 436 | 424 | 417 | 6 |
| transport | 248 | 238 | 238 | 0 |

Another change (#20825) had already removed the library tag of about 210 of the rows that the lists named; they are not repeated here.

No function is counted by two of the four lists, and every row registered under one of the four components without a tag is counted by that list.
A row that did not move names the list that counts it (`counted_by`). The compare states are those of the registry on the day of the landing.

## How an owner was decided

1. **Ruling.** The session that owns foundation, assets, vaults, l1-shared and staking read its rows in #115 and answered per address. Its answers
   were notes outside the repository; moves.tsv carries their text. A no is final here.
2. **Type rule**, for a type that two components claimed: a panic Location or landed evidence for the defining file decides; otherwise,
   if #115 reads or writes the type only inside one first-party type, it follows that holder; otherwise
   [type-owners.tsv](../RE-001-node115-function-owners/type-owners.tsv) decides. [holders.tsv](holders.tsv) has the 20 types looked at. For each, all
   callers of its decoders were followed upward until functions that name another first-party type. 15 types changed owner;
   type-owners.tsv has them with basis `holder`, so a later table-driven move does not undo this.
3. **Landed list.** Rows of the other components follow the evidence of the list or packet named in `source`. Where that evidence is only a caller, the row stays.
4. Code with the derive text of a first-party type belongs to the owner of that type, without a tag. Library generics that name no first-party type keep their tag.

The column `test` says what the function shows itself, and `--check` derives it again: `type:` its derive text, `name:` one bare type name,
`under:` the types of its nearest type-naming callers. For 1,247 of the moves the type table gives all these types to the new owner. The others rest
on the ruling or packet in their row, for example field keys, variant letters or a copy with a name.

## Findings that change an earlier statement

- `ActionDelayer` is exchange: only `Exchange` reads it, and the path `l1/src/action_delayer.rs` is not in #115.
- `SubBuilder` is orderbook: #115 reads and writes it only inside `OrderBuilderInfo`.
- The ten visitors of the nine keys d D r w e b m a A (`0x2886120` and copies) were risk by a guessed label. The keys are the fields of
  `NewPriorityRateDelayParams`: its six decoders name exactly these keys, and only its decoders call the visitors. They are action-wire.
- `SetSubDeployerInput` is the name of two types, one inside `Hip3DeployAction`, one inside `OutcomeDeployOperation`. Both holders are action-wire.

## Open

- **79 rows wait for a ruling** (`no ruling yet`). 28 of them are generic tracker and map code that main registers under bridge; their copies are l1-shared or
  foundation. The bridge list counts them until then. The [l1-shared list](../RE-001-node115-l1-shared-binary-inventory/README.md) already counts 19 of them as its own,
  so those 19 stand in a bridge and an l1-shared list at the same time until a ruling moves the rows. 22 rows of three action-wire types stay library code and are counted by no list.
- `0x15041b0`, `0x1504280` and `0x1505980` went from transport to foundation by ruling. The [foundation list](../RE-001-node115-foundation-binary-inventory/README.md),
  which landed later, still files them under transport, so no list counts them until it is recomputed.
- `0x155ca60`, `0x517feb0` and `0x53067a0` stay bridge, and `0x2a8e070`, `0x5a2f3f0` and `0x53caf10` stay transport: only their callers point elsewhere.
- 27 field writers and ABI encoders keep a library tag and are still counted by their list. Whether the tag or the count is right is not settled;
  `0x44f9a70` has the tag and its two copies `0x2940b60` and `0x5b68680` do not.
- Callers reached through registers or vtables are seen only where a function names the slot. A holder that is reached another way would be missed.

## Commands

```sh
P=research/work-items/RE-001-node115-four-list-owner-moves
python3 -B $P/owner_moves.py --check    # extents, evidence strings and holders against #115, the four lists, seven corruption controls
python3 -B $P/owner_moves.py --status   # how many registry rows carry the old, the new or a third owner
python3 -B $P/owner_moves.py --apply    # by address, on whatever body a row has; a second run changes nothing
python3 -B -m unittest tests.test_four_list_owner_moves_115
```

[offline.log](offline.log) is the output of `--check`. The first run decodes the node (about a minute).
[moved-windows.tsv](../RE-001-node115-function-owners/moved-windows.tsv) records each moved window, which lets older packets replay with the owners they were built with.
