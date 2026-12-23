# RE-010: caller- and data-backed action-wire function inventory

- **Component:** action-wire (issue 3912). **Target:** node 115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data.
- **Claim status:** extents, source paths, name slices and references are observations. Ownership is an inference,
  stated per class. No gate changes. `total_function_windows` stays null: 337 rows have no decided owner.

## Method

Same classifier as [RE-008 consensus owned inventory](../RE-008-node115-consensus-owned-inventory/README.md)
(`graph.py` is a copy), with the action-wire source prefixes `l1/src/action/` and `l1/src/action_delayer.rs` and
one added data rule. The set starts from the action-wire byte windows, every function that names an action-wire
panic location, and [leads.tsv](leads.tsv) (the 1,385 starts of the lead part list, address-proximity leads only).
It adds every function whose callers are all in the set until nothing changes, then checks every function in the
image against the wire names of the types in [types.tsv](types.tsv).

[types.tsv](types.tsv) is written by `gen_types.py` from the two harness crates
(`src/node115-alt-trading-action-serialize`, `src/node115-alt-trading-action-deserialize`). It holds 37 types:
the 92-tag `Action` enum and the 36 action payload types (`*Action`, `*Operation`, `*Args`) that the reviewed type
table of [RE-001 function owners](../RE-001-node115-function-owners/README.md) (`type-owners.tsv`) assigns to
action-wire. A type needs at least 4 names and 32 characters in all. Types the action carries but another module
defines (`Tif`, `EthEventKind`, `SetBole`, `RegisterAssetRequest2` (assets), `Hip3SchemaInput` (dex-registry), ...)
are left out so that their code is not credited here.

Two type rules:

- `name_table`: serde derives keep a type's variant or field names as a `&[&str]` slice (`VARIANTS` / `FIELDS`) in
  `.data.rel.ro`. A function that loads a slice is a user of the type when 90% of the type's names are in the slice
  and 90% of the slice's names are the type's (a larger type that holds all of a smaller type's names is not that type).
  A slice ends at its first entry that is not a relocated (pointer, length) pair or at the next address any function loads.
- `.rodata` operands that start with 90% of a type's names. Names shorter than 3 characters never count here.

## Result

4,976 functions (registry snapshot 2026-12-22, after the payload moves below). [inventory.tsv](inventory.tsv) holds
the classes `tools/catalogue.py` counts as action-wire scope; [candidates.tsv](candidates.tsv) holds the rest.

| Class | Functions | Bytes | What the evidence shows |
| --- | ---: | ---: | --- |
| `registered` | 4,367 | 4,163,109 | first-party window credited to action-wire when the snapshot was written |
| `type-strings` | 7 | 6,299 | unregistered; loads a name slice or the inline names of an action-wire type, names no library file |
| `source-path` | 2 | 2,130 | `0x36aa9a0`, `0x3c267e0`: unregistered, name only `l1/src/action/rmp_signable.rs` |
| `mixed-source` | 3 | 135,006 | `0x28cd7a0`, `0x538cd30`, `0x5397b50` (vote_global execution bodies) name `l1/src/action/vote_global.rs` and clearinghouse, perp_dex, spot_meta and qtys files |
| `caller-only` | 100 | 116,850 | every caller is in the set; no source path |
| `lead` | 211 | 213,672 | part-list lead only; other callers or none |
| `type-library` | 8 | 51,702 | type tie as `type-strings`, but also names a serde library file (a serde generic instantiated for the type) |
| `library-instance` | 79 | 220,119 | callers all in the set, names a library or vendored file |
| `base-instance` | 1 | 2,283 | same, names a `base/src` file |
| `lead-library` | 169 | 254,225 | part-list lead that names a library file |
| `other-source` | 29 | 55,508 | names a source file of another component |

- **Action-wire:** `registered`, `type-strings` and `source-path`. `registered` is credit, not proof of owner.
- **Not first-party action-wire:** `other-source` belongs to the named file; `type-library`, `library-instance`,
  `base-instance` and probably `lead-library` are generic code of the defining crate (dependency tag question). RE-001
  assigns most `type-library` rows to action-wire by its own-type rule; this packet does not count them.
- **Undecided:** `caller-only`, `lead` and `mixed-source`, 314 functions, 465,528 bytes. A caller-only row is a work list,
  not a count.

The 2026-12-17 snapshot had 874 undecided rows (926,398 B). Since then other packets registered more action-wire
windows, and the new types decide more rows. The 172 windows moved here (below) were registered elsewhere before, not
undecided.

## Payload field visitors moved to action-wire (2026-12-18)

RE-001 settled that the 79 action `payload` types are action-wire (their decoders are reached only from the variant
dispatch of `Action`) and moved their `expecting` windows, but not their field visitors. `payload_moves.py` finds
registered windows of other components that (1) load the `FIELDS` slice of one of the types above and (2) are called
only by decoders that RE-001 `owners.tsv.gz` assigns to action-wire by `own-type` with a `payload` type. 172 windows
(78,790 B) qualify, every one two calls below an `Action` variant dispatcher: staking 82, bridge 20, fees 20,
vaults 20, exchange 10, orderbook 10, risk 10 ([payload-moves.tsv](payload-moves.tsv), `move` lines of
[offline.log](offline.log)). Their component becomes action-wire, and their label names the type of the calling
decoder instead of the earlier guess (for example `l1/bridge BridgeWithdrawalRequest fields` becomes
`action-wire ValidatorSignWithdrawalAction fields`; `l1/fees BaseFeeRates` becomes `StartFeeTrialAction`).
`CDepositAction` and `CWithdrawAction` have the same four field names; 8 visitors serve both decoders and are
labelled `CDepositAction/CWithdrawAction`. Ids, extents, sources and evidence are unchanged. The moves are appended to
RE-001 `moved-windows.tsv`, so `moved.py` `restore()` replays older packets with the old owners and labels.

Not moved (owner open): the `OutcomeDeployOperation` visitors (dex-registry, some have callers outside the dispatch
tree), `Hip3DeployAction` and `UserOutcomeAction` visitors (dex-registry) and `SpotDeployAction` visitors (assets),
which sit four calls deep; and the foundation / `vendored-crates` windows.

## Limits

- Callers reached only through a register or a table this scan does not see are missed; tables are tied to code that
  takes an address at most 0x200 bytes before the slot.
- Branch targets are matched by byte pattern against function starts, not by disassembly.
- Two types with the same field names cannot be told apart by their slice; the payload moves use the caller's type.
- Classes depend on the registry at `--write` time ([registered.tsv](registered.tsv), [frontier.tsv](frontier.tsv)).
  The check reports later registrations and does not fail on them.

## Check

```sh
python3 -B research/work-items/RE-010-node115-action-wire-owned-inventory/gen_types.py
python3 -B research/work-items/RE-010-node115-action-wire-owned-inventory/payload_moves.py --self-test
python3 -B research/work-items/RE-010-node115-action-wire-owned-inventory/inventory.py --self-test
python3 -B research/work-items/RE-010-node115-action-wire-owned-inventory/inventory.py --write
python3 -B tools/run_tests.py --only test_action_wire_owned_inventory_115.py
```

`gen_types.py` rewrites types.tsv; `inventory.py --write` takes a new snapshot. Needs numpy and Git LFS
(`owners.tsv.gz`). Four altered inputs change the result: a dropped window, a window registered elsewhere, an added
outside caller and withheld type names.

## Next

Decide the 434 undecided rows; settle the `OutcomeDeployOperation`, `Hip3DeployAction` and `SpotDeployAction`
visitor owners with the dex-registry and assets leads; decide whether `type-library` rows carry a dependency tag.
