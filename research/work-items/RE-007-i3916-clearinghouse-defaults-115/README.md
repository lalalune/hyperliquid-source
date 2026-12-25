# RE-007 #3916 · What #115's MessagePack reader of `Clearinghouse` needs, and what it fills in

- Component ID: risk (Clearinghouse state). Follow-up to
  [user-row-round-trip](../RE-007-i3916-user-row-round-trip-115/) (merged
  PR #19010), one struct further out: the reader of `Clearinghouse` calls
  the reader of `UserStates` that the earlier packets ran.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `b333b4794c` (main of 2026-12-24).
- Claim status: observation for the #115 bytes and the interpreted inputs.
  The Python model is validated against those inputs only. No function body
  is claimed equal and nothing in `src/` changes.
- Scope included: the reader `0x1beb080..0x1bf03eb` and the writer
  `0x4481380` run on what it returns, with 268 functions entered on these
  inputs that the earlier packets of this series do not list (212,534
  bytes; listed with their ends in `verify.py`). Excluded: the variant
  `Hip3` of `moh`, every list and map with content, the second copy of the
  reader (`0x4b04cf0`), the reader's callers. The binary was parsed and
  interpreted, never executed.

## Prior work on main

| Packet | What it has | What this packet adds |
|---|---|---|
| [clearinghouse-fields](../RE-008-clearinghouse-fields-115/) | the 19 names and offsets, read from a serializer | which the reader needs and which it fills in, and with what |
| [clearinghouse-json-first](../RE-007-node115-clearinghouse-json-first/), [-second](../RE-007-node115-clearinghouse-json-second/) | the JSON readers, statically: elements 8, 13 and 18 have a default (empty map, default time, zero), a repeated key is an error, an unknown key is skipped, an array needs its first 18 elements | the same for the MessagePack reader, run, and 16 fields with a default inside the nested structs |
| [i11362-pair-a](../RE-001-node115-i11362-pair-a/) | the default of `kto` in a reader of `ReferenceOracleConfigs`, statically | the value written for it |
| [risk-clearinghouse-seq-read](../RE-007-risk-clearinghouse-seq-read/), [fee-field-owners](../RE-004-node115-fee-field-owners/) | callers and the text `struct Clearinghouse with 19 elements` of `0x1beb080` | the reader run end to end |
| user-states-struct, user-row-round-trip | the writer `0x4481380` on hand-laid memory, for `user_states` | the writer on a whole `Clearinghouse` that the reader built |

No README on main that names the readers entered here gives the values
60.0 and 0.05. `0x4481380` is one of three `Clearinghouse` writers named on
main (`0x4481b40` and `0x4482170` are the others); which of them saves the
state is not established here.

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3916-clearinghouse-defaults-115/verify.py \
  | diff -u research/work-items/RE-007-i3916-clearinghouse-defaults-115/offline.log -
python3 tests/test_clearinghouse_defaults_115.py
```

Needs Python 3; no network. Under half a minute.

## Method

The smallest input was found by asking the reader: starting from an empty
struct, each refusal (`missing field`, `expected struct X`, `with 2
elements`, `unknown variant`) said what to add next, until the reader took
the input (157 runs of an exploratory script, not in the packet). The
writer was then run on the result, and its output shows the fields that
were not given.

The packet holds the outcome as a model: every field with its value and
whether the reader needs it. From the model it builds 252 inputs:

| Group | Inputs | Expectation |
|---|---|---|
| `ask` | the needed fields added one at a time, in the model's order | before each, `missing field` names exactly that field |
| `whole` | needed fields only; every field; every field without names, with and without its last element; an unknown name added; `m` as the number 0 | all six give the same bytes, with and without names, and `znfn` and `lnsgt` read from the reader's result are 0 and 1970-01-01 at midnight |
| `short` | the form without names with 17 and with no elements; `m` as the number 1 and as `zz` | the two lengths are refused with `invalid length`; the other two are recorded |
| `without` | every field removed in turn from the full input | `missing field` for a needed one, the same bytes for the others |
| `twice` | every field given twice | `duplicate field` |
| `nil` | every field given as `nil` | refused with `invalid type: unit value`, or read where the model's value is `nil`; the text is recorded |
| `other` | every number, boolean and time changed | the writer shows the changed value |

## What #115 does

- Of the 19 fields of `Clearinghouse`, the reader needs 16 and fills in
  `daily_exchange_scaled_and_raw_vlms` (empty), `lnsgt`
  (`1970-01-01T00:00:00`) and `znfn` (0). These are the three that
  clearinghouse-json-first found for the JSON reader.
- Inside the nested structs it fills in at least 16 more (see Limits for
  three that the model does not hold):

| Struct | Filled in | Value written |
|---|---|---|
| `UserStates` | `asset_to_oi_szi`, `open_order_tracker`, `ar` | empty |
| `Oracle` | `err_dur_guard` | `err_duration` 60.0, both times `nil` |
| `Oracle` | `msoe` (`MidToSpotOracleEmaTracker`) | `e` empty, `g` a guard like the one above |
| `Oracle` | `lmpe`, `psro`, `pmpo`, `pmep`, `mpcg` | empty |
| `ReferenceOracleConfigs` | `kto` | empty |
| `ReferenceOracleConfig` | `r` | 0.05 |
| `ErrDurGuard` | `first_err_time`, `last_err_time` | `nil` |

- A struct that is filled in when absent still needs its own fields when
  given: `open_order_tracker` needs `user_to_data`, `err_dur_guard` needs
  `err_duration`, `msoe` needs `e` and `g`.
- The reader asks for the needed fields in the order of the struct (the
  list is in `offline.log`), 38 in all for the variant `Main` of `moh`.
- The smallest input is 670 bytes; the writer gives 973 bytes with names
  and 144 without. Reading the 973 or the 144 bytes gives the same bytes
  again.
- The `nil` inputs give the reader's name for each field's type, among
  them `struct ErrDurGuard`, `struct MidToSpotOracleEmaTracker`, `struct
  OpenOrderTracker`, `a nonzero u8` for `max_withdraw_leverage`, `a nonzero
  u64` for `bucket_millis`, `u64 for NtlPriv` for `znfn` and the three
  amounts, `i64 for NtliPriv` for `total_net_deposit`. The full list is in
  `offline.log`.
- The unit variant `m` of `ReferenceOracleConfig` is taken by name or by
  number: 0 is written as `e`; 1 is taken too; `zz` is refused with
  ``unknown variant `zz`, expected one of `e`, `a`, `d` ``.
- The form without names is taken with 19 or with 18 elements (`znfn` left
  off) and refused with 17, as clearinghouse-json-first found for the JSON
  reader.

## Results

| Measure | Result |
|---|---|
| Model (not every field, see Limits) | 63 fields: 43 needed, 19 filled in, 1 variant name |
| Inputs | 252, each as the model says |
| Read | 48 (6 whole, 1 short, 19 without, 4 nil, 18 other) |
| Refused | 204 (38 ask, 3 short, 43 without, 62 twice, 58 nil) |
| One-byte instruction mutations | 7 of 7 change the input they were found with |
| Other hasher keys; other fill of two record words | same bytes |
| `tests/test_clearinghouse_defaults_115.py` | 5 tests |

## Limits

- The model does not hold every field of two nested structs. The binary's
  own texts are `struct ReferenceOracle with 4 elements` (`0x5cb9d6`) and
  `struct ReferenceOracleConfig with 5 elements` (`0x5cbd5d`); the model
  has 3 of each. The reader does not refuse an input without the other
  three, and the writer's bytes here do not show them.
  [reference-oracle-messagepack](../RE-007-risk-reference-oracle-messagepack/)
  names the fourth field of `ReferenceOracle`: `pxdg`, with a default.
- The model's values and flags are typed in from what the reader and the
  writer gave. The first full run differed from the model on 5 inputs:
  four fields of filled-in structs were marked as filled in and are needed
  once their struct is given. What the packet checks is that one model
  explains all 252 inputs, not that the model was known beforehand.
- The filled-in values are seen through the writer, except `znfn` and
  `lnsgt`, which are also read from the reader's result at the offsets
  clearinghouse-fields gives. A value the writer would change on the way
  out would not be noticed for the others.
- Six mutations invert the last conditional jump that a refused run shares
  with the full one. They show the jump is on the path, not one field's
  test: each also changes the two accepted sample inputs, and three change
  most of the sample. With the jump for `meta` inverted the reader returns
  a value without `meta`; the harness reports it as `error kind 165`, which
  is a byte of the fill and no error of the reader.
- The seventh changes the 1 of `cmp qword [rsp+0x40],1` at `0x1bec315` to
  2: only `znfn` given twice changes, and it is then read.
- For the 58 `nil` inputs and two of the `short` ones the model has no
  text; the reader's text is recorded.
- Modelled, not run: the reader's record as in user-states-round-trip, the
  thread-local hasher keys, and the function `0x1879450` that returns their
  address (27 bytes with two `fs:` reads, pinned in `verify.py`; not
  counted among the 268).
- The interpreter does not model the integer-to-float conversion at
  `0x3423281`, so the three float fields are given as floats only.
- No Rust comparison in this packet.
- Not run: `Hip3` (its first needed field is `limits`), any content in the
  lists and maps, the form without names cut short, wrong types other than
  `nil`.
- No progress gate is requested.

Next question: the same for the variant `Hip3` of `moh`, and a
`Clearinghouse` with one asset in `meta.universe` and `oracle.pxs2`.
