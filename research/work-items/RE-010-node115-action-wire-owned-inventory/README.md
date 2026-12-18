# RE-010: caller- and data-backed action-wire function inventory

- **Component:** action-wire (issue 3912). **Target:** node 115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data.
- **Claim status:** extents, source paths, name slices and references are observations. Ownership is an inference,
  stated per class. No gate changes. `total_function_windows` stays null: 874 rows have no decided owner.

## Method

Same classifier as [RE-008 consensus owned inventory](../RE-008-node115-consensus-owned-inventory/README.md)
(`graph.py` is a copy), with the action-wire source prefixes `l1/src/action/` and `l1/src/action_delayer.rs` and
one added data rule. The set starts from the action-wire byte windows, every function that names an action-wire
panic location, and [leads.tsv](leads.tsv) (the 1,385 starts of the lead part list, address-proximity leads only).
It adds every function whose callers are all in the set until nothing changes, then checks every function in the
image against the names of the types in [types.tsv](types.tsv): the 92 serde tags of `Action` and the 13 of
`OutcomeDeployOperation`, both read from `src/node115-alt-trading-action-serialize`.

Added rule (`name_table`): serde derives keep a type's variant names as a `&[&str]` slice (`VARIANTS`) in
`.data.rel.ro`. A function that loads a slice holding at least 90% of a type's names is a user of that type. A slice
ends at its first entry that is not a relocated (pointer, length) pair or at the next address any function loads.
Observation ([offline.log](offline.log)): exactly six slices qualify, three with all 92 `Action` tags and three with
all 13 `OutcomeDeployOperation` names, and 31 functions load them.

## Result

5,147 functions (registry snapshot 2026-12-17). [inventory.tsv](inventory.tsv) holds the classes `tools/catalogue.py`
counts as action-wire scope; [candidates.tsv](candidates.tsv) holds the rest.

| Class | Functions | Bytes | What the evidence shows |
| --- | ---: | ---: | --- |
| `registered` | 3,691 | 3,551,066 | first-party window credited to action-wire when the snapshot was written |
| `type-strings` | 2 | 17,740 | `0x50c35b0` and `0x50c5a90` reference all 13 `OutcomeDeployOperation` names inline; not registered |
| `source-path` | 0 | 0 | no unregistered function names only action-wire source files |
| `mixed-source` | 3 | 135,006 | `0x28cd7a0`, `0x538cd30`, `0x5397b50` (vote_global execution bodies) name `l1/src/action/vote_global.rs` and clearinghouse, perp_dex, spot_meta and qtys files |
| `caller-only` | 330 | 239,017 | every caller is in the set; no source path |
| `lead` | 541 | 552,375 | part-list lead only; other callers or none |
| `library-instance` | 224 | 301,652 | callers all in the set, names a library or vendored file |
| `base-instance` | 2 | 2,732 | same, names a `base/src` file |
| `lead-library` | 312 | 524,452 | part-list lead that names a library file |
| `other-source` | 42 | 67,427 | names a source file of another component (spot_meta, perp_meta, clearinghouses, books, qtys, oracle, artifact) |

- **Action-wire:** `registered` and `type-strings`. `registered` is credit, not proof of owner.
- **Not action-wire:** `other-source` belongs to the named file; `library-instance`, `base-instance` and probably
  `lead-library` are generic code of the defining crate.
- **Undecided:** `caller-only`, `lead` and `mixed-source`, 874 functions, 926,398 bytes. A caller-only row is a work list,
  not a count ([component ownership](../RE-001-node115-fde-component-ownership/README.md) found the calling component
  right in 168 of 1,677 cases).

## Owner questions found by the name-slice rule (not changed here)

Observation from the `name slice` lines of [offline.log](offline.log):

- `OutcomeDeployOperation` (13 names): its serializers (`0x2902a60`, `0x2904810`, `0x44bb100`, `0x44bd0a0`, `0x50c88f0`)
  are registered to action-wire, its identifier visitors (`0x2886700`, `0x28874c0`, `0x2888290`, `0x2888560`, `0x445a030`,
  `0x445adf0`, `0x445bbc0`, `0x445bea0`, `0x50b8080`, `0x50b8e50`) to dex-registry. One type has one defining module; which
  one is unknown (the binary has no panic location for it). Until it is decided the two unregistered `type-strings`
  rows count as action-wire, following the serializers.
- Six windows labelled as `alt_state_decode` `VoteGlobalAction` / `ValidatorL1VoteAction` decoders (`0x2871710`,
  `0x2888ae0`, `0x4686df0`, `0x4694200`, `0x50b9730`, `0x534f7a0`) were registered as foundation with dependency
  `vendored-crates`, and five action-wire windows labelled `Deserialize for ValidatorL1VoteAction` (`0x2888e30`,
  `0x28890e0`, `0x4693ce0`, `0x46943a0`, `0x50b9210`) load the `OutcomeDeployOperation` slice. Resolved: both vote enums
  nest that enum (`VoteGlobalAction::LL` and `ValidatorL1VoteAction::O` in `src/node115-alt-trading-action-serialize/src/vote_global.rs`),
  so the labels fit. The six were moved to action-wire afterwards (RE-001 function owners, `moved-windows.tsv`); the
  snapshot here still lists them as registered elsewhere.

## Limits

- Callers reached only through a register or a table this scan does not see are missed; tables are tied to code that
  takes an address at most 0x200 bytes before the slot.
- Branch targets are matched by byte pattern against function starts, not by disassembly.
- Classes depend on the registry at `--write` time ([registered.tsv](registered.tsv), [frontier.tsv](frontier.tsv)).
  The check reports later registrations and does not fail on them.
- The catalogue also reads [RE-010 action-wire mapped inventory](../RE-010-node115-action-wire-mapped-inventory/README.md),
  whose bracketed rows are address proximity, not ownership.

## Check

```sh
python3 -B research/work-items/RE-010-node115-action-wire-owned-inventory/inventory.py --self-test
python3 -B research/work-items/RE-010-node115-action-wire-owned-inventory/inventory.py --write   # new snapshot
python3 -B tools/run_tests.py --only test_action_wire_owned_inventory_115.py
```

Needs numpy. Four altered inputs change the result: a dropped window, a window registered elsewhere, an added
outside caller and withheld type names.

## Next

Decide the 874 undecided rows from type evidence (add more action types with long, distinctive name lists to
[types.tsv](types.tsv)), settle the `OutcomeDeployOperation` owner with the dex-registry lead, and decide the
vote decoder labels above.
