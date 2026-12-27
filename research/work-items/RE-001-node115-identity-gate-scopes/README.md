# RE-001 · The function lists behind three identity gates (transport, fees, bridge)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never executed.
Components `transport` (#3911), `fees` (#3913) and `bridge` (#3917). Measured on main `ac32790c18`.

**The identity gates of transport, fees and bridge are open again since 2026-12-26.** Their packets pin a list of functions and call it the whole component. Every
function on those lists is raw-equal, but the lists are not the components: functions are missing, and functions of other owners are counted. CONTRIBUTING.md allows
a true gate only for a packet that covers the entire scope. This packet matches nothing and changes no registry row, owner, inventory or count.

**What opens a gate** (made explicit on 2026-12-27, after a review of the first version): a function of the component that its list leaves out. A matched function of another owner
on the list is an error of the inventory, but it does not open a gate, because the list still covers the scope. The closed gates need the same correction of their lists:
storage counts 24 of 130 functions that are published for foundation (14,813 bytes), serialization 9 of 192 (1,050 bytes). For neither does a published
strong or probable answer lie outside the list. Whether those lists are complete beyond the published answers was not tested here.
A function that is not matched, whose owner is undecided and that has the component as its lead keeps the gate open too, until it is decided or matched.
Otherwise a later ruling would open the gate again.

| | transport | fees | bridge |
| --- | ---: | ---: | ---: |
| Functions on the list, all raw-equal | 238 (148,917 bytes) | 488 (728,731) | 424 (547,440) |
| Missing by a published answer | 32 (13,567) | 11 (23,368) | 1 (402) |
| of these not raw-equal | 28, 651 bytes open | 0 | 1, 47 bytes open |
| Missing by our reading, no answer yet | 15 (7,219), 13 with 769 bytes open | 3 (75), none open | 2 (1,172), both with 121 bytes open |
| On the list, published for another owner or undecided | 33 (6,354) | 25 (16,863) | 108 (67,817) |
| On the list with a strong or probable answer for the component | 1 | 16 | 30 |
| On the list, component only because main has it there (R7, weak) | 22 | 15 | 22 |
| On the list without any published answer | 182 (117,959) | 432 (681,623) | 264 (369,524) |

Every open byte lies in an address field; no byte outside one differs. Raw-equal includes fields filled with values read from the node, by the user's decision.
[missing.tsv](missing.tsv) has one row per missing function: rule, strength, equal bytes, fields, and where it is registered now. [other-owner.tsv](other-owner.tsv)
has the functions of other owners. The owners come from the [ownership rules](../RE-001-node115-ownership-rules/rules.md) and their tables.

## Transport

- 31 of the 32 missing functions read or write the type `NodeIp`; the last, `0x47613c0`, holds the derive text of `AlertConfig`. They are registered under staking (4),
  foundation (20) and action-wire (8). The inventory left out what main tags as a library, but by R1 the tag does not matter. Four of the 32 have no such tag,
  and 11 have no row in the inventory at all.
- **The owners of `NodeIp` and `AlertConfig` are not proved.** The rules give both to transport because `type-owners.tsv` says `reviewed`, and those rows cite only registrations
  of ours. If `NodeIp` is not transport, the 31 are not missing, but the `NodeIp` functions on the list have to leave it. The same holds for `AlertConfig` and `0x47613c0`.
- If library-tagged windows were left out, as for component bytes in CONTRIBUTING.md, four would remain missing (`0x26a7330` `0x422fb10` `0x5a2fb10` `0x5278fd0`), all raw-equal.
- So the case for transport is the weakest of the three. If neither type is transport, no missing function is known and the gate has to be judged again. The first version of this
  page said that the gate fails under every reading because of the 33 functions of foundation on the list; that was wrong, see *What opens a gate*.
- `0x595ec00` is registered under transport, is not on the list, and is published as consensus (probable).

## Fees

- This is a list problem, not a matching problem. The 11 missing functions read `UserTokenState` or `Boms`. By T3 both types belong to fees (probable): only the fee state and the
  staking discount hold them. All 11 are raw-equal, registered under assets (6) and foundation (5). The older type table says exchange and assets.
- The list counts `0x3c10000` (4,750 bytes), whose owner is undecided. Undecided owners were also one reason for reopening
  the [vaults gate](../RE-001-node115-agy-vaults-identity-closure/README.md); there, three handlers without a window came on top.

## Bridge

- Missing are three writers of records with two fields: `0x5afcc70` (`UserAndUsd`) and `0x5afd6b0`, `0x44d46b0` (`UserAndNonce`). Only the first has a published answer. All are probable.
- The inventory files them as library because of main's tag, yet it counts six writers of the same kind as bridge: `0x2920320` `0x44d3d10` `0x2921010` `0x2922440` `0x44d5f70` `0x5afebd0`.

- `0x5597a60` (1,498 bytes, raw-equal) is registered under bridge and published as bridge (R1, probable), but it stands only on the second list of the gate packet,
  `pinned_fp_functions.tsv`, not among the 424. The table above does not count it as missing. Its answer rests on how two other copies are registered.

## What is needed to close them again

1. Settle the owners of `NodeIp` and `AlertConfig` on evidence from the node, and state one rule for library-tagged bodies that show a type of a component. Apply it to all three lists.
2. Answer the functions that have none: 15 for transport, 3 for fees, 2 for bridge, and those on the lists (182, 432, 264). Decide `0x3c10000`. A label, a place or a caller is not an answer.
3. Move the functions to their owners in both directions, agreed with the sessions that hold the other lists, and rebuild the three inventories.
4. Fill the open address fields: 651 and 769 bytes for transport, 168 for bridge.
5. Measure callees, data and unwind records again on the new lists. The unwind records are nearly done: 62 of the 64 functions in `missing.tsv` have the verdict `equal` in the ledgers
   that `tools/unwind_registry.py` reads. Only `0x5afcc70` and `0x5afd6b0` have none. (The first version said that the fees and bridge functions had none; that was wrong.)
6. Update the counts in `research/progress.json`, and test that the list is complete before setting a gate to true.

## Limits

- `raw_equal_bodies` and `total_function_windows` in `research/progress.json` still describe the old lists.
- The lists were searched for missing functions by the texts, keys and variant arrays of `NodeIp`, `AlertConfig`, `UserTokenState`, `Boms`, `UserAndUsd`, `UserAndNonce` and `DestinationAndUsd` only.
  Other types can add more.
- The published answers were used as they stand. The functions with another owner or without an answer were not read again, apart from a few.
- The data, call and unwind claims of the three gate packets were not measured again here.

## Reproduce

```sh
python3 -B research/work-items/RE-001-node115-identity-gate-scopes/recount.py --check
python3 -B -m unittest tests.test_identity_gate_scopes_115
```

[recount.py](recount.py) reads registry and tables from the commit in [summary.json](summary.json), so later moves do not change the record; `--write --commit REV` measures another
commit. It stops if a published strong or probable answer for one of the components lies outside both its list and [candidates.tsv](candidates.tsv).
