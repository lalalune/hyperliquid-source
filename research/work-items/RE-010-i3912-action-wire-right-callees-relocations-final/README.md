# RE-010 #3912: two right bodies, and the 417 filled windows whose callees still differ

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Method and rules of the fields: `RE-001-node115-relocation-engine/README.md`.

## Question

Many action-wire rows reuse the compiled body of another window. `RE-001-node115-operand-content-audit` (`reuse.tsv`) compares such pairs inside
#115: a call that reaches another function body there means that another instance was compiled. Which rows can be put right with bodies
that packets on main already hold, and which filled rows have the same problem?

## Two rows put right

| window | compiled body from | proof |
| --- | --- | --- |
| 0x53c9970 | `RE-001-i3925-vaults-action-and-subaccount-serialize` | its texts `CreateSubAccountAction` and `name` are at +20 and +104; the replaced body had `RegisterReferrerAction`, `code` |
| 0x5a2fe40 | `RE-005-i3912-ledger-copy-bindings` (`NodeIp`) | all four compiled callees are equal to those of #115 (995 B and three times 142 B) |

15 fields, 752 bytes, both windows raw-equal. All 15 destinations are read from #115 under the owner's decision of 2026-12-17; the engine
counts 12 as resting on their type only. `rebuild.py --proof` checks the six facts of the table. Id, owner and tag are unchanged.

0x44c4cb0 (`VoteAbciDigestAction`) looked ready too, but in the body of the ledger packet the callee at +228 has 926 bytes and in #115
901, and behind the GOT field at +376 it is 558 against 398. It stays open.

## Correction to slices a to h

`callees-differ.tsv` lists **417 windows that slices a to h filled although at least one callee in #115 has another body than the callee of
the window that gave the compiled body**. Their bytes are equal to #115, but the instance is not proven to be the right one:

- 124 name no compiled function of their own. Here the wrong instance was compiled. The READMEs of the slices reported 119 of them.
- 293 name their own compiled function, so the source window says little about them. Their own compiled callees were never compared with
  #115. The READMEs of the slices did not mention these.

By the rule for this work such a row should be compiled again and not filled. The filled rows were not taken back, because a raw-equal row
on main is not replaced by one with fewer equal bytes; the unfilled row is in `prior_candidate`. They are open and no identity gate for
action-wire may close on them. The READMEs of the slices now say so.

The first difference is usually not in the direct callee but one or two calls deeper, in helpers that exist in several forms, such as
0x25e8bf0 (650 B) and 0x41c6610 (532 B), or 0x25e8750 (1,184 B), 0x41c6110 (1,270 B) and 0x57cf860 (1,201 B). A repair is therefore a build
with the right writer or error type, not another name for the same type.

## Limits

- The table compares #115 with #115. It cannot see a wrong instance in a row that reuses no other window.
- No gate is changed.

## Reproduce

```sh
P=research/work-items/RE-010-i3912-action-wire-right-callees-relocations-final
python3 $P/rebuild.py --check --self-test
python3 $P/rebuild.py --proof
python3 -m unittest tests.test_action_wire_relocations_final_115
```
