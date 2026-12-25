RE-001 i3925: function inventory of the vaults component in node #115
====================================================================

- Component: `vaults` (issue #3925). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.
- Question: which functions make up vaults, so that `total_function_windows` is a count and not null?
- Claim status: the set follows from three inputs by the rule below. Each owner is an observation (path
  Location, derive string, cited caller) or a recorded inference (the `reason` column says which).
  It is a lower bound for code reached only through tables or indirect calls (see Limits).

Rule
----

Universe: every FDE extent that one of these assigns to vaults:
the owner ledger [RE-001-i3925-vaults-owner-ledger](../RE-001-i3925-vaults-owner-ledger/README.md) (426 rows, cited callers,
keys and derive strings), the central owners table
[RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md) `owners.tsv.gz`, and the window registry.
Each function gets the first owner that applies:

1. [decisions.tsv](decisions.tsv): 22 explicit rows, each with its reason;
2. the owner ledger, when its owner is definite (no `?`, not `unsettled`);
3. the registered component;
4. the owners table.

Conventions are those of the owners packet: derived code goes to the type's owner, also inside a serde,
rmp-serde or serde_json generic that inlines the visitor; drop glue is `sysroot:core`; payload types of the wire
`Action` enum are action-wire (as in e78dd1f76b).

Result
------

| | Functions | Bytes |
| --- | ---: | ---: |
| Universe | 307 | |
| **vaults** | **235** | **355,038** |
| raw-equal window | 187 | 268,056 |
| equal outside relocation fields only | 48 | 86,982 |
| registered with different extents | 0 | 0 |
| not compared | 0 | 0 |

The rule selected 207 ledger rows, 20 registrations and eight explicit decisions.
The remaining 72 rows break down into 60 action-wire, five dependency, three
sysroot:core, two orderbook, one exchange and one dex-registry. Some raw-equal
windows include fields placed from values decoded out of #115.

Revision 5 (after main 846c0591d7)
----------------------------------

The last three uncompared functions have windows: `0x44a97b0`
([distribute](../RE-001-i3925-vaults-distribute-match/README.md)), `0x44ad9e0`
([add_deposit](../RE-001-node115-vaults-add-deposit/README.md)) and `0x44af2f0`
([settlement](../RE-001-i3925-vaults-share-split-match/README.md)). All 235 functions are compared. With the
exclusions of revision 4 the progress counts are 187 raw plus 46 relocation-only. The
[closing audit](../RE-001-i3925-vaults-closing-audit/README.md) lists the evidence beyond code. The identity gate stays open.

Revision 4 (RE-007 #3920, base e3edefce1c)
------------------------------------------

The three [tag 52 receivers](../RE-007-i3920-ownership-decisions/README.md)
at `0x2bef4a0`, `0x54cb650` and `0x54cb960` add 2,331 bytes to vaults and
remove the same extents from DEX. Each has 713/713 fixed bytes. The refresh
also finds eight vaults registrations added since revision 3, two updated
raw comparisons (`0x366b0d0` and `0x366b350`) and the full-length
`0x44ae810` replacement. These changes predate this review.

`--moves` reports four differences between the decision and the registered
component. The ledger assigns two sequence writers to dependencies and
`0x2c3c800` to exchange. `0x4515ea0` is still registered under action-wire.
The progress counts include only compared first-party vaults registrations
whose owner above is vaults. They exclude the three disputed incoming rows,
the outgoing reader and the rust-alloc dependency at `0x3dda220`. This
leaves 187 raw plus 43 relocation-only. The identity gate stays open.

Revision 3 (main e0d932db31)
---------------------------

- Refreshed against the live registry and catalogue: 0x366b0d0, 0x3feb630, 0x44ab4a0 and 0x44ad030 are now registered
  vaults windows, equal outside relocation fields (registered by other packets; no window is added here). 0x44ae810 is
  registered with comparison_mode extent-mismatch and gets that state instead of a relocation-only state.
- New state values: differs (non-relocation bytes unequal) and extent-mismatch. No vaults row is in differs.
- Universe grew by 5 registry rows: 0x2263f50 (exact copy of the rmp-serde collect_seq 0x21f9730; new decision: dependency,
  as the ledger files the original), 0x3dda220 (Follower iterator to amount Vec, tagged rust-alloc, component vaults kept),
  0x5b064c0 (pvs pretty JSON field), and the ledger's dependency rows 0x21f9730 0x415d040 now carry vaults windows tagged
  vendored-crates:rmp-serde. --moves no longer reports a dependency-owned row whose window carries a dependency tag.
- `progress.json` vaults: total_function_windows 224, raw_equal_bodies 185, normalized_only_bodies 34
  (registered under vaults; 0x4515ea0 is still registered under action-wire). Identity stays false: 3 functions are
  uncompared (0x44a97b0 distribute, 0x44ad9e0 share update, 0x44af2f0 share split settlement) and 0x44ae810 differs in extent.

Revision 2 (main a2810ac4bb)
---------------------------

- The three owners-table leads are now decisions (decisions.tsv, reasons there). 0x3694920 stays vaults: its only
  caller is vault_amount 0x44a9430 (inference). It is now matched from source by RE-001-i3925-vaults-holding-value
  (relocation-only, 637/637 non-relocation bytes). 0x44fa140 and 0x44fa1f0 go to orderbook: they are rmp field writers whose
  only callers are the order writers 0x4499aa0 (reached from `l1/book slab::Entry::serialize` 0x4218d70 0x42190e0) and
  0x449add0; an old vaults mapped inventory had listed them by address proximity only. Both stay unregistered.
- Three VaultRelationship serializers 0x28bb8a0 0x44a8150 0x4d800c0 were re-sourced on main by the compiled p12 rematch
  (RE-002-i3929-p12-trading-state-rematch, #11389). They are now equal outside relocation fields instead of raw-equal, so
  raw-equal fell from 188 to 185. No vaults window was added or removed by this revision.

Registry moves made with this packet
------------------------------------

72 windows on main ab8cdb72af, rows appended to [moved-windows.tsv](../RE-001-node115-function-owners/moved-windows.tsv) (`moved.py restore()`
gives packets their old view). Ids, extents, sources and evidence are unchanged; labels that began with `vaults `
now begin with the new component.

- 53 vaults -> action-wire. 50 are field visitors and `visit_bytes` readers of wire Action payloads (ledger class
  `action-type`, field lists cited there): CreateVaultAction 10, SubAccountSpotTransferAction 10, SubAccountTransferAction 5,
  NetChildVaultPositionsAction 5, VaultModifyAction 5, VaultTransferAction 5, VaultDistributeAction 5, SubAccountModifyAction 5.
  3 are the `expecting` windows of VoteGlobalVaultModification (decision: its decoders 0x180f630 0x2f94740 0x47e6f50
  0x305e730 are action-wire; inference).
- 6 vaults -> foundation/rust-core: drop glue of Vault 0x30253c0 0x34aa630 0x3d09140 0x3f37f80 0x44e0b60 and of
  DepositOutput 0x44e1250; drop glue is sysroot:core by the owners-packet convention.
- 1 vaults -> dex-registry: 0x44a38a0, the Hip3BackstopLiquidatorParams rmp writer (type owner dex-registry; its
  source is RE-007-node115-dex-registry-rmp-records; its only caller 0x3d2efd0 is an abci serialize_field).
- 12 -> vaults, each carrying a vaults type's derive code: six serde_core derive decoders, of Ownership 0x17fdca0 0x2f81d60
  0x47d4bf0 and ParentVaultState 0x184e180 0x2fd4b40 0x48257c0, 0x18c1e80 (SubAccountTracker JSON decoder) and 0x1f70680 (SubAccount decoder) were foundation;
  the two alt-trading-json Vault decoders 0x401c770 0x408abc0 foundation; the VaultRelationship field visitors
  0x2867660 (bridge) and 0x4447ba0 (foundation).
  The full list with source components is the tail of moved-windows.tsv and the reason column of inventory.tsv.

Kept against a weaker lead: the four rmp `serialize_field` clones 0x44f9110 0x44faec0 0x44fad20 0x4e0c820 stay vaults
(ledger said library generic): two hold Vault key literals inline and each has one caller, a Vault serializer.

Closure check
-------------

[closure.py](closure.py) disassembles all 235 functions and finds 787 distinct external
direct call or branch targets. For the 12 without an owner it scans relative references
throughout `.text`. All have candidate callers outside vaults. See [offline.log](offline.log).

Limits
------

- Functions reached only through vtables, GOT slots or function pointers, and not flagged by any of the three inputs,
  are not searched for. 0x41ca680 (taken by `lea` in 0x44a97b0) shows such functions exist; it is in the set because
  it is registered.
- 0x3694920, 0x44fa140 and 0x44fa1f0 enter through the owners table only (one caller / one mapped inventory): leads.
- ChildVaults serializers 0x27690d0 0x53cde80 keep their registered vaults owner; the ledger leaves them `action-wire?`.
- Revision 2 listed 11 uncompared (seven core bodies, 0x3feb630 and three owners-table leads); after revision 3 three remained, 0x44a97b0 0x44ad9e0 0x44af2f0; revision 5 has none.

Reproduce
---------

    python3 research/work-items/RE-001-i3925-vaults-function-inventory/inventory.py
    python3 research/work-items/RE-001-i3925-vaults-function-inventory/inventory.py --moves
    python3 research/work-items/RE-001-i3925-vaults-function-inventory/closure.py
    python3 tools/run_tests.py --only tests/test_vaults_function_inventory_115.py

`--refresh` rebuilds inventory.tsv from the live registry and a locally rebuilt catalogue (`make catalogue`).
The test's controls: dropping a decision, flipping a ledger owner, and a registry entry that contradicts a definite
ledger owner each change the result.
