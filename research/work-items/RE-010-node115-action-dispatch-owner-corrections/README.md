# RE-010: owner corrections for windows registered under action-dispatch

- Component: `action-dispatch` (issue #3924); 17 windows (11,474 bytes) move to `action-wire` (#3912); 9 std generics (2,579 bytes) get a dependency tag.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the decoded tables and references; inference for the owner. No window is added or
  withdrawn, no match status changes, no gate changes. `total_function_windows` stays null.

## Result

Five registered windows (4,214 bytes) labelled `l1/exchange PerpDeploy (16-variant + alias) JSON/RMP visit_str` were
registered for `action-dispatch`. They are serde field-identifier visitors of the perpDeploy action payload, not dispatch code.

| Window | Bytes | VARIANTS table | Sibling already registered for action-wire |
| --- | ---: | --- | --- |
| 0x2ba5930 (JSON) | 853 | 0x644d330 | 0x2ba4e30 `visit_bytes` |
| 0x2ba5c90 (RMP) | 836 | 0x644d330 | 0x2ba4e30 |
| 0x444f9b0 (JSON) | 853 | 0x648a7b8 | 0x444eb60 |
| 0x444f660 (RMP) | 836 | 0x648a7b8 | 0x444eb60 |
| 0x5471cb0 (RMP) | 836 | 0x64a9f20 | 0x54711b0 |

Observations ([offline.log](offline.log)):

- Each window passes a 17-entry `&[&str]` table to `serde_core::de::Error::unknown_variant` (one copy of that function per
  codegen unit). Decoded through the `R_X86_64_RELATIVE` relocations, all three tables hold the same names: `registerAsset
  setOracle insertMarginTable setFeeRecipient haltTrading setMarginTableIds setOpenInterestCaps setFundingMultipliers
  setMarginModes setDeployerFees setFeeScale setFundingInterestRates disableDex setPerpAnnotation migrateDexQuoteToken
  setFundingClamps hip3Star`.
- In every copy the only other registered function whose instructions address the same table is a `visit_bytes` of the same
  identifier, already registered for `action-wire` as "Perp deploy action (16 variants, setFeeScale alias)".

Inference: the five windows belong to the same type as their `visit_bytes` siblings. Action payload types and their codecs are
`action-wire` code (the 28 payload codec windows moved in 134c9b7604 follow the same rule). The binary holds no
`PerpDeployAction` string, so the type name comes from the variant set, not from a symbol.

Change: `component` set to `action-wire` for the five rows in `research/byte-windows/fp-action-dispatch.json`. Bodies,
extents and evidence are unchanged, so the credit moves between components and is not new.

## Second correction: vote_global PerpDex limit setters

Twelve registered windows of 605 bytes each (7,260 bytes, all raw-equal), registered for `action-dispatch` by
[RE-010-i3924-action-dispatch-perp-dex-limits-wave3](../RE-010-i3924-action-dispatch-perp-dex-limits-wave3/README.md),
now registered for `action-wire`: 0x28d9220, 0x28d9480, 0x28d96e0, 0x28d9940, 0x53a2eb0, 0x53a3110, 0x53a3580, 0x53a37e0,
0x53a3a40, 0x53a3ca0, 0x53a3f00, 0x53a4160.

Observations ([offline.log](offline.log), `setters` in [records.json](records.json)):

- Each one has exactly one caller (E8 or E9 rel32): 0x28cd7a0, 0x538cd30 or 0x5397b50, the three copies of the vote_global
  apply function (45,860 / 44,573 / 44,573 bytes, unregistered). Each caller addresses first-party panic Locations in
  `l1/src/action/vote_global.rs`, `l1/src/dex_registry/clearinghouses.rs`, `l1/src/dex_registry/perp_dex.rs`,
  `l1/src/qtys/impl_ntl.rs`, `l1/src/qtys/impl_wei.rs` and `l1/src/spot_meta.rs`.
- In address order the setters sit in two runs. When first recorded, before each run was `vote_global short decimal` (0x28d8e40,
  0x53a2ce0) and after it a vote_global payload decoder or serializer (0x28d9ba0, 0x53a45d0), all registered for `action-wire`.
  The 519-byte paired limit setters 0x28d9010, 0x53a3370 and 0x53a43c0 (the leads below) have since been registered for
  `action-wire` too, so they are now the nearest registered neighbours; every neighbour is still `action-wire`.
- None of the twelve, and none of their callers, is in the entry, group or private lists of
  [RE-010-node115-action-dispatch-scope](../RE-010-node115-action-dispatch-scope/README.md): dispatch never reaches them.

Inference: they are helpers of the vote_global apply code. `l1/src/action/*` is an `action-wire` pattern in
`research/components.json`, and the neighbours in the same codegen units are `action-wire` windows. The callers also inline
dex-registry code, so `dex-registry` is the other candidate; `action-dispatch` has no support. Labels now begin with
`vote_global PerpDex limit setter`; ids, bodies and evidence are unchanged. The 519-byte functions 0x28d9010,
0x53a3370 and 0x53a43c0 in the same runs share the callers and were `action-wire` leads; they are now registered for
`action-wire` (0x28d9010 as an exact copy of 0x53a3370).

Counts after this step: 29 raw-equal and 586 other relocation-qualified `action-dispatch` windows (see the third
correction for the current numbers).

## Third correction: std generics registered as first-party code

Nine windows in `research/byte-windows/bridge-p01.json` were registered for `action-dispatch` without a dependency tag, although
their own boundary basis reads "std generic compiled for a first-party key layout". They are now `foundation` with a dependency
tag, as the other std monomorphs in the registry are (for example `BTreeMap::from_iter` in `fde-twins-foundation.json`):

| Windows | Bytes | Dependency |
| --- | ---: | --- |
| `BTreeSet<16-byte enum key>::from_iter` at 0x5345600, 0x5346320, 0x5346940, 0x5346ee0, 0x5347370, 0x5347860, 0x5347ce0, 0x53482d0 | 8 x 244 | `rust-alloc` |
| `insertion_sort_shift_left` for that key at 0x53e8770 | 627 | `rust-core` |

Observations (`std_generics` in [records.json](records.json)): none of the nine addresses a first-party panic Location. Each
`from_iter` body calls the registered `rust-alloc` monomorph at its address range (for example 0x51d15f0), the insertion sort
0x53e8770 and one unregistered helper, the collect-sort-bulk-build shape of `BTreeSet::from_iter` in the Rust 1.95.0 sysroot.
The insertion sort calls nothing. Ids, labels, bodies and evidence are unchanged; none of the nine was raw-equal.

Counts after all three corrections: `research/progress.json` for `action-dispatch` is 29 raw-equal and 578 other
relocation-qualified windows, from the regenerated catalogue at this commit.

## Fourth correction (2026-12-24): a copy of the Action drop glue

`node115-dcopy-277eab0` (0x277eab0, 4,160 B, exact-copies-differing-callees.json) was registered for action-dispatch
by the copy search's `callers` rule: of its five direct callers, the only first-party one is the central stream action
caller 0x27048a0 (the other four are std drop glue of containers). The code is drop glue of the action type:
- its label and the copy search name the twin `node115-aw-action-drop-units-26aede0` (0x26aede0, 4,160 B,
  `drop_in_place<node115_alt_trading_action_deserialize::Action>`), registered for action-wire;
- every first-party direct callee is action-wire drop glue (0x27811a0, 0x27814c0, 0x27826b0); the other 27 carry
  rust-core or rust-alloc tags;
- all twelve other registered `Action` destructors (0x189f8b0, 0x26aede0, 0x2df7e50, 0x4873c80, 0x4df4e50, 0x59520e0,
  0x2309b80, 0x2c97a00, 0x3d8e910, 0x5632f20, 0x5b1d0f0, 0x51c1f00) are action-wire.

The window moves to action-wire (component field only; id, label, body and evidence unchanged). The move is recorded
in [RE-001 function owners moved-windows.tsv](../RE-001-node115-function-owners/moved-windows.tsv), so the copy
search test replays it under its registered owner. `DROP_COPIES` in corrections.py rederives twin, callees and callers
from the binary and the registry; `check_drops` fails when the window is not registered for the owner, the twin is not
a same-size drop-glue window of that owner, or a first-party callee is registered elsewhere.

## Open leads found on the way (not registered)

- 0x598b020 addresses the third table 0x64a9f20 and is unregistered: likely the JSON `visit_str` of the third codegen unit.
- 0x279a260, 0x2ba4330, 0x3760a20 and 0x444e060 address the first two tables and are unregistered (probably `visit_enum`
  or `Deserialize` bodies of the same enum). These are `action-wire` leads.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-action-dispatch-owner-corrections/corrections.py
python3 -m unittest tests.test_action_dispatch_owner_corrections_115
```

Needs Capstone 5 and NumPy. The script fails when a table, its names, its referencing functions or a window registered
owner differ from [records.json](records.json), or when a setter caller, caller Location or neighbour, or a std generic callee changes.
