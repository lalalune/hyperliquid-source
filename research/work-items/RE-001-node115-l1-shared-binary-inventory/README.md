# RE-001-node115-l1-shared-binary-inventory: which functions of node #115 are l1-shared, decided from the binary

- Component: `l1-shared` (issue #3914). Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Claim status: ownership inference, with one written reason per function. The extents, the references and the counts are recomputed from the binary.
- It registers, moves and withdraws no window and changes no gate. The registry columns are a snapshot of commit `f96cf1e4d1`.

## Question

The registry cannot show what is missing from it. Which functions does the binary itself tie to l1-shared, and what does the identity gate still
lack for them: windows, unwind records, data objects, call targets?

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| **owned** | **815** | **1,461,050** |
| of these, registered under l1-shared (untagged) | 539 | 827,253 |
| registered under another owner or with a dependency tag | 264 | 571,058 |
| **without a window** | **12** | **62,739** |
| compared: raw-equal / equal outside relocation fields / different | 58 / 745 / 0 | 4,514 / 1,393,797 / 0 |
| registered under l1-shared, but the binary gives it to bridge | 12 | 27,387 |
| registered under l1-shared, undecided | 23 | 27,237 |
| undecided in all | 59 | 121,236 |

The owned total has three layers of different strength. A reviewer can subtract the last two.

| Layer | Rules | Functions | Bytes |
| --- | --- | ---: | ---: |
| names an l1-shared type, file or set of keys, or is decided by hand | `derive-text`, `keys`, `location`, `type-name`, `by-hand` | 377 | 784,121 |
| names only a type that occurs nowhere but inside an l1-shared type | the `-held` rules: UniqueKeyState, ValueState, Range, Point | 326 | 584,317 |
| no rule finds it; it keeps the owner it has on main | `owner-on-main`, with the evidence of the earlier packets in its row | 112 | 92,612 |

The type table gives UniqueKeyState to foundation and calls ValueState split. RE-008-node115-consensus-owner-corrections and the owner rulings of
2026-12-25 give their writers to l1-shared. Until the type table is changed, the second layer is a proposal.

### Owned functions without a window

| Function | Bytes | Evidence |
| --- | ---: | --- |
| `0x2bb52a0` `0x2bb7270` `0x2bb98a0` `0x548ebd0` `0x5491190` | 5,686 / 9,763 / 2,133 / 2,132 / 4,772 | Location `l1/src/bole/user_state.rs:239` |
| `0x2c62820` `0x55defd0` `0x55e16d0` | 8,258 / 9,978 / 8,338 | the same Location, but they stand among exchange functions, so the line can be inlined |
| `0x2bb68e0` `0x2bba100` `0x548f430` `0x5490660` | 2,435 / 3,191 / 3,191 / 2,862 | no own Location; between the functions above; decided in RE-001-node115-open-lead-rulings |

### Proposed owner moves

[proposed-moves.tsv](proposed-moves.tsv) has 276 rows, each with its rule and evidence. Nothing is moved here.

- 264 to l1-shared: 116 from foundation/vendored-crates, 58 foundation, 24 bridge, 23 consensus, 14 exchange, 13 abci, 6 orderbook, 2 action-wire.
  The other 8 are l1-shared/vendored-crates rows that name an l1-shared type and only lose the tag. The tagged rows are derived readers with a type name in their own text;
  RE-004-node115-fees-binary-inventory counts such rows too.
- 12 to bridge: 11 functions of UserAndNonce and the writer `0x5afce10` of UserAndUsd.

## What the identity gate still lacks for the 815 functions

| Part | State |
| --- | --- |
| Code | 12 functions have no window (62,739 bytes). No window of an owned function differs outside its relocation fields. |
| Unwind records | 748 equal, 0 equal except padding, 0 different, 67 without a verdict (205,336 bytes): the 12 above and 55 with a window. 739 `.eh_frame` records and 292 of 349 exception tables are inside registered data windows. |
| Data | 788 `.rodata` addresses, 105 not in a data window (48 functions). 294 `.data.rel.ro` addresses, 14 not in a data window (29 functions). |
| Call targets | 2,874 distinct functions: 2,856 registered; 4 owned without a window; 12 without a window whose owner is only a lead; 2 with no owner (`0x451d1c0`, `0x53485b0`). 797 of the 815 functions reach registered functions only. |

The lists are in [owned.tsv](owned.tsv) (one row per function), [data-objects.tsv](data-objects.tsv) and [call-targets.tsv](call-targets.tsv).
RE-001-node115-l1shared-low-expiry-unwind found a difference in the exception table of `0x3be8660`, but for an earlier body that did not match.
The matched body has no verdict, so it is counted as such.

## Rules

[spec.py](spec.py) lists the files, types and keys with a reason for each. The rules run in this order; the first that applies decides.

1. `by-hand`: [decisions.tsv](decisions.tsv), 105 functions with a reason. 130 conditions in it (callers, callees, Locations, keys, names) are tested
   in the binary. Rows without a condition say so.
2. `derive-text`: text such as "struct AgentTracker with 14 elements" names a type of the component.
3. `keys`: the function holds every field name of one type, as text, as a MessagePack string or as a stored three-byte value.
4. `location`: a panic Location in one of the eight l1-shared files. They are the files of `l1/*` in research/components.json that no narrower pattern takes.
5. `type-name`: the function passes the bare type name, and not more names of other types.
6. `owner-on-main`: registered under l1-shared, untagged, and nothing in the binary says otherwise.
7. `reached-only`: every path up the call graph ends in an owned function, but the function names nothing itself. These 8,571 container and library bodies
   are not counted. They keep their owner on main; the nine without a window are undecided.

Conventions of RE-001-node115-function-owners apply: derived code belongs to the owner of the type, L1Map code to foundation, drop glue and unnamed
library generics to the library. BOLE reserve types stay with exchange.

## Limits

- An owned function that has no type name, key, Location or registered owner, and no caller chain that ends only in owned functions, is not found. A function
  of another component that only inlined an l1-shared Location is counted, unless decisions.tsv says otherwise.
- The owner-on-main rows depend on the registry. They are the part a registry count cannot check.
- Undecided: eleven sequence writers of tracker votes (library or l1-shared), twelve BOLE lending steps and five related functions (exchange or l1-shared), and single
  functions listed in decisions.tsv, each with what would decide it.
- "Equal" for unwind repeats the verdict of the committed comparisons or data windows; no object was rebuilt here. Registered unwind windows have
  computed link fields.
- A data address counts as compared if a data window contains that one address. The length that the code reads is not known here. Data reached
  through a pointer in another object is not followed.
- 368 functions make 763 indirect calls or jumps. Their targets are not resolved. 236 calls through GOT slots go to imports or to slots without a function in this file.

## Reproduce

Python 3 with capstone 5.0.7 and the target at `artifacts/node/115/hl-node`. The first run decodes the binary (about one minute) into the ignored `work/` folder.

```sh
python3 -B research/work-items/RE-001-node115-l1-shared-binary-inventory/l1_shared_inventory.py --check   # offline.log
python3 -B research/work-items/RE-001-node115-l1-shared-binary-inventory/l1_shared_inventory.py --live    # what the registry changed since
python3 -B tools/run_tests.py --only tests/test_l1_shared_binary_inventory_115.py
```

`--check` decides every candidate again, reads `.eh_frame` with a second reader, recomputes the references and the counts, and runs five corruption controls.
It does not recompute the registry columns; `--write` does. scan.py and features.py are adapted from RE-004-node115-fees-binary-inventory.
