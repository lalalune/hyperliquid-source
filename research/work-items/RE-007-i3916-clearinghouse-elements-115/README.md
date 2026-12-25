# RE-007 #3916 · One entry in each list and map of `Clearinghouse`, and the variant `Hip3`, through #115's reader and writer

- Component ID: risk (Clearinghouse state). Follow-up to
  [clearinghouse-defaults](../RE-007-i3916-clearinghouse-defaults-115/)
  (merged PR #19080), which ran the reader on a `Clearinghouse` whose 25 lists and
  maps were empty and whose `moh` was the variant `Main`.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `660f3513f0` (main of 2026-12-25).
- Claim status: observation for the #115 bytes and the interpreted inputs.
  The Python model is validated against those inputs only. The type names
  are the reader's own error texts. No function body is claimed equal and
  nothing in `src/` changes.
- Scope included: the reader `0x1beb080` and the writer `0x4481380` on what
  it returns, with 207 functions entered on these inputs that the earlier
  packets of this series do not list (238,655 bytes; listed with their ends
  in `verify.py`). Excluded: more than one entry, the inner lists of an
  entry (`margin_tiers`, `v`, `asset_to_oi_cap`, `sub_deployers`), the
  fields of `UserState`, `UserData` and `ScaledAndRawVlm` (given empty), the
  second variants of the enums inside entries. The binary was parsed and
  interpreted, never executed.

## Prior work on main

| Packet | What it has | What this packet adds |
|---|---|---|
| [risk-state-codecs](../RE-007-node115-risk-state-codecs/) | `OraclePx` has `u`, `p`, `d`; the writers leave `u` out when it is 1970-01-01; `pxs2` is a list of arrays of three | the reader run on what the writer gives: the form without names is then refused; the name `px` |
| [state-sequence-writers](../RE-002-node115-state-sequence-writers/) | `0x38b81c0` listed as a buffered `OraclePx` writer | a control on its test for the default time |
| [alt-epoch-records](../RE-008-alt-epoch-records/) | a note on `0x1a02170` (a price is never zero) | two controls in that reader |
| [p15-reference-oracle-writers](../RE-001-p15-reference-oracle-writers/) | `ReferenceOracle` keeps the key order `ktm`, `utl`, `roc`, `pxdg`, and `ReferenceOracleConfig` has 5 fields, from the writers | the reader's counts (4 and 5) and `pxdg` read and written with an entry |
| [reference-oracle-config-change-rmp](../RE-007-node115-reference-oracle-config-change-rmp/), [oracle-content-entries](../RE-001-node115-foundation-oracle-content-entries/) | the fields `m`, `n`, `r`, `k`, `c` in that order; `k` and `c` optional and left out when none | the consequence run: the writer's form without names with `c` alone is read as `k` |
| [median-tracker-readers](../RE-001-node115-median-tracker-readers/) | the reader `0x18cee20` of `MedianStreamTracker` | one control in it |
| [dex-registry-identity-batch-9](../RE-007-node115-dex-registry-identity-batch-9/) | `Hip3Limits` reader `0x1b71080`; `daily_px_range` is never zero | one control in it |
| [dex-metadata-reader](../RE-007-i3920-dex-metadata-reader/) | the `Hip3` reader of the dex registry: an array of 3, 4 or 5 is accepted; the backstop, `ss` and `df` fields | the same six fields met from `Clearinghouse`; the writer's form without names when `ss` is given |
| [user-states-round-trip](../RE-007-i3916-user-states-round-trip-115/) (PR #18999) | the first case of a writer's form without names that its reader refuses or reads otherwise (skipped fields of a user row) | three more cases of the same kind, below |
| [abci-state-writer-copies](../RE-009-node115-abci-state-writer-copies/) | the state writer there uses the form with names (`to_vec_named`) | not linked to this writer here; see Limits |
| [user-row-field-forms](../RE-007-i3916-user-row-field-forms-115/) (merged PR #19042) | the entries of `user_to_state` with content | not repeated; the entry is given empty here |

The readers and writers of the other entries have many static packets on
main (for example RE-004-node115-perp-meta-rmp-decoders,
RE-010-node115-exchange-readers, RE-001-node115-oracle-writers).
This packet does not re-derive them; it runs them from one input each and
records what comes back.

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3916-clearinghouse-elements-115/verify.py \
  | diff -u research/work-items/RE-007-i3916-clearinghouse-elements-115/offline.log -
python3 tests/test_clearinghouse_elements_115.py
```

Needs Python 3; no network. About a minute.

## Method

As in clearinghouse-defaults, the smallest entry each list takes was found
by asking the reader (an exploratory script, not in the packet), and the
writer then showed what the reader had filled in. The packet holds the
outcome as a model, one entry per list or map and one value for `Hip3`, and
builds 257 inputs from it.

The round trip with names cannot show a field that the reader fills in and
the writer leaves out. The reader can: given an empty list for a struct it
answers `invalid length 0, expected struct X with N elements`. The group
`count` asks this of every struct of this model and of the model of
clearinghouse-defaults, and N is compared with the fields the writer shows
plus the hidden ones named here.

| Group | Inputs | Expectation |
|---|---|---|
| `entry` | each of the 25 entries and `Hip3`, with every field and with the needed ones only | the same bytes with names for both; reading those bytes gives them again; reading the writer's form without names gives them again, except for `pxs2` |
| `without`, `twice` | every struct field of an entry removed, and given twice | `missing field` for a needed one and the same bytes for the others; `duplicate field` |
| `nil` | each entry given as `nil` | recorded: the reader's name for the entry's type |
| `count` | an empty list for each of 31 structs, `Clearinghouse` itself included | the reader's count equals the model's; three structs take an empty list and give no count |
| `hidden` | 30 inputs on the fields the writer leaves out | see below |
| `price` | nine inputs on `OraclePx` | see below |

## What #115 does

- All 25 entries and `Hip3` are read, written, and read again to the same
  bytes with names.
- The reader fills in at least 10 fields of entries and 8 of `Hip3` that
  the writer shows:

| Entry of | Type named by the reader | Filled in, as written |
|---|---|---|
| `meta.universe` | `PerpAssetInfo` | `marginMode` `normal` |
| `meta.marginTableIdToMarginTable` | `(nonzero u32, MarginTableSerde)` | `collateral_token` 0 |
| `oracle.ror.ktm` | `(key, MedianStreamTracker)` | `m` nil |
| `oracle.ror.roc.kto` | `(key, ReferenceOracleConfigChange)` | `m`, `n`, `r` nil |
| `oracle.msoe.e`, `oracle.lmpe` | `(usize, DeterministicEma)` | `last_sample_time` nil |
| `oracle.mpcg` | `(key, ErrDurGuard)` | `first_err_time`, `last_err_time` nil |
| `moh` as `Hip3` | `Hip3Limits`, `Hip3Schema`, `Hip3State` | `oracle_updater`, `fee_recipient` nil; `asset_to_oi_cap`, `sub_deployers` empty; `deploy_time` 1970-01-01T00:00:00; `n_reserve_deployments_used` 0; `disabled_state` `Na`; `m` false |

  The key of `ktm`, `kto` and `mpcg` is an enum with variants `s` and `p`;
  `s` holds `usdtUsdcPx` or `nativePx`. `Hip3Limits` needs all six of its
  fields.
- Hidden fields. The reader's count is larger than what the writer shows
  for five struct types (7 of the 28 counts, `OraclePx` being asked three
  times); the other 21 match, `Clearinghouse` with 19 among them:

| Struct | Count | Hidden | Type, from the reader's refusals | Written when |
|---|---|---|---|---|
| `ReferenceOracle` | 4 | `pxdg` | a list of (key, `ErrDurGuard`) | not empty |
| `ReferenceOracleConfig` | 5 | `k`, `c` | booleans | true |
| `ReferenceOracleConfigChange` | 5 | `k`, `c` | optional booleans | given |
| `OraclePx` | 3 | `u` | a date and time | not 1970-01-01T00:00:00 |
| `MainOrHip3::Hip3` | 6 | `hip3_backstop_liquidator_state`, `ss`, `df` | `Hip3BackstopLiquidatorState` (one field `user_to_deposit`, a list of (user, `NtlPriv`)), optional `Hip3StarState`, a list of (usize, `Hip3DeployerFeeState`) | backstop and `df`: not empty; `ss`: given |

  This corrects clearinghouse-defaults, whose model has 3 fields for each
  of the first two structs. The names and the order `k`, `c` are on main
  already (table above); the counts from the reader are what this adds.
- The two sequenced maps of `Hip3` with content. `user_to_deposit` keeps
  the order given, both ways round, and refuses one user twice with
  `duplicate key`. An entry of `df` is `Hip3DeployerFeeState` with `df`
  (`Hip3DeployerFee`: `fs` a float, `gm` an enum written `enabled`, also
  taken as the number 0) and `lct`, filled in as nil.
- The writer's form without names, read by the reader. With names all 81
  written results give the same bytes again. Without names 69 do; the
  twelve others are of four kinds, each a field left out before a later
  one:
  - `OraclePx` with `u` at its default: two elements, refused with
    `invalid type: integer \`1\`, expected a formatted date and time string`
    (5 inputs). `[u, p]` given directly is refused with `invalid length 2,
    expected struct OraclePx with 3 elements`. The writer's test is
    `test bpl,bpl; jne` at `0x38b8234` in `0x38b81c0`, mutated here
    (risk-state-codecs has the rule statically).
  - `ReferenceOracleConfig` with `c` true and `k` false: the form without
    names is byte for byte the one of `k` true and `c` false (checked), and
    it is read as that. It is read, as another value. The same for
    `ReferenceOracleConfigChange` with `c` given and `k` not (3 inputs).
  - `Hip3` with `ss` given and the backstop at its default: refused with `invalid length 0, expected struct
    Hip3BackstopLiquidatorState with 1 element` (1 input).
  - `Hip3` with `df` not empty and the backstop and `ss` at their
    defaults: refused with `invalid type: integer `0`, expected a tuple
    of size 2`; the list of `df` is taken for the backstop (3 inputs).
- The reader takes `px` for `p` in `OraclePx`; `p` and `px` together are a
  `duplicate field \`p\``.

## Results

| Measure | Result |
|---|---|
| Inputs | 257, each as the model says |
| Read | 102 (52 entry, 18 without, 3 count, 23 hidden, 6 price) |
| Refused | 155 (37 without, 55 twice, 25 nil, 28 count, 7 hidden, 3 price) |
| Structs whose count the reader gives | 28 of 31; all equal the model with its hidden fields |
| Written results read again with names | 81 of 81 give the same bytes |
| Written results read again without names | 69 read again; 9 refused; 3 read as another value |
| One-byte instruction mutations | 6 of 6 change sample inputs; 4 change only the pair they were found with |
| Other hasher keys; other fill of two record words | same bytes |
| `tests/test_clearinghouse_elements_115.py` | 7 tests |

## Limits

- The model was typed in from exploratory runs and then fitted. The packet
  shows that one model explains the inputs.
- The hidden names come from the name tables next to the known names in the
  binary and from trying one- and two-letter names; the count check shows
  that none is missing in 28 structs. `UserState`, `UserData` and
  `ScaledAndRawVlm` take an empty list, so they give no count, and their
  fields are not in this model. `Hip3StarState` takes one too and is
  written as an empty map: its fields are not in this model either.
- What the node does with this. abci-state-writer-copies matched the
  node's generic state writer (ten copies) to source that serializes with
  `to_vec_named`, and its control with the form without names does not
  match. So state saved by that writer has names, and the four kinds above
  do not arise there. This packet did not trace the writer run here to
  that one, and does not show that no other path writes these types
  without names.
- Modelled, not run: two more reads of the thread-local hasher keys
  (`0x2b55a81`, `0x2b52283`), in the same way as the three sites of
  user-states-round-trip; the keys are taken as set. The bytes of both
  sites are checked.
- No outcome of the first 246 inputs was predicted before it was seen. The
  eleven inputs on the two sequenced maps were written into the packet
  after six of their outcomes had been seen in exploratory runs; the other
  five held on the first run.
- The entries use small numbers (0, 1, 0.5) and several fields of one entry
  share a value, so the round trip does not show each number carried to its
  own field.
- Two mutation outcomes are not outcomes of the target: at `0x1b7219f` an
  error the harness does not decode (kind byte 0), and at `0x1a02acb` a
  call of a function outside the listed ones, where the run is stopped.
- That the refused `Hip3` forms have four elements is inferred from the
  refusals; the forms without names are not in `vectors.tsv`.
- Modelled, not run: as in clearinghouse-defaults (the reader's record, the
  hasher keys, the function `0x1879450`).
- `verify.py` loads the verifiers of 15 earlier packets. `records.json`
  holds their SHA-256 (`depends`), so a change in one shows as record
  drift. `tools/x86_115.py` is maintained and is not pinned.
- No Rust comparison in this packet.
- No progress gate is requested.

Next question: more than one entry per collection: which keep the order
given, which sort, and which refuse a key given twice.
