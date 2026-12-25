# RE-001 #3925: function list of vaults, decided from the binary

- Component: `vaults` (part of #3925). No gate changes and no window moves. Nothing is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
  The binary is read as data and never run.
- Question: which functions make up vaults, if the list is not taken from the registry, and what does the identity bar of
  [RE-015 constants](../RE-015-node115-constants-denominator/README.md) still miss for them?

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| Registered under vaults | 240 | 366,775 |
| of these, not vaults by the evidence of the binary | 27 | 15,155 |
| of these, owned | 213 | 351,620 |
| Owned, but registered under another owner or tag | 76 | 53,177 |
| **Owned** | **289** | **404,797** |

Every owned function has a window: 188 are raw-equal and 101 are equal outside relocation fields. [open.tsv](open.tsv), the list of
owned functions without such a window, is empty. Four of the 289 are undecided (below).
[inventory.tsv](inventory.tsv) gives the decision and the evidence for all 2,292 functions examined: 285 vaults, 1,554
library, 443 other components, 10 undecided.

**Owned, registered elsewhere** (76, with a proposal per function in [moves.tsv](moves.tsv)):

| What | Functions | Owner on main |
| --- | ---: | --- |
| readers of the user state of a Vault (`struct UserState with 4 elements`: vault_entry_time, ownership, net_ledger_change, last_deposit_time) | 20 | foundation, risk |
| readers of VaultSpotMode (variants `D` and `U`) | 29 | action-wire, foundation |
| readers and writers of VaultRelationship | 11 | foundation, info-api |
| writers of ParentVaultState (`mptc`, `ptc`; field `pvs`) | 5 | abci, staking |
| readers of a pair with a Vault, and of a list of SubAccount | 2 | foundation |
| JSON writers of one Vault field, called only by the Vault serializer | 9 | foundation |

Three types are called UserState in #115. Only the one with four fields holds an Ownership, and every path up from its readers ends
in a Vault. The two others stay out.

**Registered under vaults, owned by somebody else** (27): 6 dex-registry (writers of `Hip3BackstopLiquidatorParams`), 7 exchange
(two staking deposits, one order, one with a Location of exchange/impl_abstraction.rs, three expecting texts of the lending
type `Share`), 4 info-api reply records, 3 orderbook (`Relationships` is the child, parent and sibling record of an order), 2 action-wire,
1 bridge (withdraw3), and 4 windows with a dependency tag, which are library code.

## Undecided

- Counted, because main has them under vaults: the three createVault handlers `0x2bdd3b0`, `0x54a45a0`, `0x54a4cb0` and the
  address function `0x46dba10` that only they call.
- Not counted, without a window: creation of a sub account from an action (`0x285c7e0`, `0x5342e30`, `0x5343700`; 7,358 B) and vault
  distribution from an action (`0x2bddac0`, `0x54a53c0`, `0x54a6000`; 8,649 B). If these six are vaults, the count is 295 and six
  functions lack a window. They call functions of vaults, hold no own Location, and arms of the action dispatcher call them.

Six more functions without a window hold a Location of `l1/src/exchange/impl_vault.rs` (`0x2c3d6a0`, `0x2c3f5e0`, `0x5594f60`, `0x55988f0`,
`0x559ac10`, `0x559e900`). That file is exchange by the path rule. `0x596c600` (1,269 B), the third reader of L1Map with the user state of
a Vault, has no window and is foundation, like its two copies. `summary.json` lists all 25 functions without a window that use an owned one;
each has a decision.

## The other parts of the identity bar

[measure.py](measure.py) finds every branch and every rip-relative operand of the 289 functions again.

| Part | Count | Result |
| --- | ---: | --- |
| Unwind records ([unwind.tsv](unwind.tsv)) | 289 | 282 equal, 4 differ in padding only (`0x44aad40`, `0x44abfb0`, `0x44acdc0`, `0x44ae810`), 3 without a verdict (`0x274bfc0`, `0x274c270`, `0x47fd9b0`), 0 different |
| `.rodata` addresses ([data.tsv](data.tsv)) | 454 | 451 in a registered data window; not `0x5f7198`, `0x79db76`, `0x7d08e0` |
| `.data.rel.ro` addresses | 206 | 201 in a registered data window; not `0x64200b8`, `0x6424d70`, `0x647b398`, `0x647b3a8`, `0x647fda0` |
| `.data` addresses | 6 | all in a registered data window |
| Functions called or jumped to ([calls.tsv](calls.tsv)) | 928 | 927 have an exact or relocation-qualified window; `0x4e386d0` (2,193 B, called by `0x4d7f3b0`) has none |
| Functions only taken by address | 13 | all have such a window |
| Imported functions | 4 | `_Unwind_Resume`, `bcmp`, `memcmp`, `memcpy` |
| Calls and jumps through a register or a table | 212 | no static target; not resolved |

Six of the eight open data objects are used only by functions that main has under another component. The other two are `0x7d08e0`, the text
`enum VaultSpotMode` of the expecting functions `0x292cfd0`, `0x44dcb70` and `0x4d9c4f0`, and `0x647b398`, the text
`struct Ownership with 2 elements` of `0x402c950`.

## How a function is decided

[scan.py](scan.py), [features.py](features.py) and [rules.py](rules.py) are the files of the
[bridge inventory](../RE-011-i3917-bridge-binary-inventory/README.md), unchanged. [spec.py](spec.py) and [anchors.tsv](anchors.tsv) hold what is
special to vaults. They decode all 135,313 functions once and do not read the registry. [inventory.py](inventory.py) examines
their candidates, every function whose users are all in vaults at any depth, and every window registered under vaults:

1. `vaults` if its derive or expecting text names only types of vaults, all its first-party Locations are in l1/src/vault/ or
   l1/src/sub_account.rs, a closure packet shows what it does (anchors), it uses the field or variant names of one type together, or
   it is a serialize_field instance with a key that only serializers of vaults call.
2. [decisions.tsv](decisions.tsv) holds the decisions made by reading. Each states what the call graph must show, and the script refuses
   the decision if it shows something else.
3. `library` if main tags it as a dependency and rule 1 does not apply. This includes the default visitor methods of serde (up to
   194 bytes) that only pass the expecting text of a type, and rmp-serde generics that only call the readers of a type.
4. A function registered under vaults without a name of its own stays if every path up the call graph ends in vaults.
5. Maps and rows of a Vault or its user state are foundation, as every L1Map reader. Drop glue is library.
   `undecided` otherwise, with what would decide it.

Seeds and rulings used: RE-007-node115-vaults-closure, RE-001-i3925-vaults-function-inventory, RE-001-node115-function-owners,
RE-001-node115-open-lead-rulings, RE-007-i3920-ownership-decisions. The last one gives `0x2bef4a0`, `0x54cb650` and `0x54cb960` to
vaults. The rulings on claims of action-wire, bridge, fees and transport of 2026-12-25 name no function owned here.

## Observed, inferred, open

- Observed: extents, call edges, texts, Locations, field names, references, and the verdicts of the committed comparisons.
- Inferred: ownership. That a function reached from vaults alone is vaults code; that the enum with the variants `D` and `U` is VaultSpotMode
  (three functions pass that name with both variants, and the first named functions above all 21 users of both are of vaults
  or VoteGlobalVaultModification); the owners named for reply records, which hold no type name.
- 14 of the VaultSpotMode readers are registered under action-wire; the inventory of that component left 6 of them open. Moving the 76 functions changes the
  totals of the components that have them now. That is for a coordinator to decide.
- `0x52962f0` (3,805 B), a MessagePack writer of rows with a list of SubAccount, is tagged library here, while its two sister copies `0x2248b10` and
  `0x413fd30` are registered under vaults without a tag and stay counted. The three should get one owner.
- scan.py leaves out rip-relative operands of instructions with a 0x66 prefix (93 in the owned functions), because the decoder reports
  a 2-byte displacement there. measure.py includes them. The candidate rules, here and in the other inventories, do not see them; they are
  constants and pieces of names, not calls.
- A function reached only through a register, without a name, would be missed.
- Data: only the objects that code refers to directly are listed, not what their pointers lead to. "In a data window" means that a registered,
  authenticated comparison covers the address, not that the whole object of the source is known.
- The recorded owner, compare state and data windows are those of main on 2026-12-25 (commit `cb24611308`). At that commit the digest of
  `research/byte-windows/evm-3918-dec24.json` in the registry index was stale; `--write` ran with a scratch copy of the index in which
  that one digest was refreshed. `--check` does not need the byte index.

## Reproduce

Python 3.12 with capstone. The first run decodes the binary (about two minutes) into `work/vaults-binary-inventory/`.

```
python3 research/work-items/RE-001-node115-vaults-binary-inventory/inventory.py --check
python3 research/work-items/RE-001-node115-vaults-binary-inventory/measure.py --check
python3 tools/run_tests.py --only tests/test_vaults_binary_inventory_115.py
```

[offline.log](offline.log) is the output of the two checks. They compare the extents with a second reader and the operands with a second
decode, decide every function again and run ten corruption controls.
