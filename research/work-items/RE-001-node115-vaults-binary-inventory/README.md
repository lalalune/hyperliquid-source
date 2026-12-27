# RE-001 #3925: function list of vaults, decided from the binary

- Component: `vaults` (part of #3925). Six reviewed moves and the three createVault moves applied. The identity gate is open.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
  The binary is read as data and never run.
- Question: which functions make up vaults, if the list is not taken from the registry, and what does the identity bar of
  [RE-015 constants](../RE-015-node115-constants-denominator/README.md) still miss for them?
- Fourth version, 2026-12-26: the three createVault handlers out, vault distribution decided (both exchange). The third had three clones of the Vault record in, three one-key writers out, three sub-account handlers decided. It follows the [ownership rules](../RE-001-node115-ownership-rules/rules.md) (R1 to R7) and an independent review.

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| **Owned** | **269** | **401,083** |
| of these, proved by a type, key set, Location or receiver (strong) | 262 | 386,715 |
| probable (three copies of a list writer and two inlined clones, R2b) | 5 | 13,320 |
| weak: nothing in the body shows the owner, they stay as on main ([weak.tsv](weak.tsv)) | 2 | 1,048 |
| Registered under vaults on main | 269 | 401,083 |

The two lists now agree at every start and end. The [placement replay](../RE-001-i3925-vaults-clone-placement/)
binds 58 relocation fields in the three clones independently compiled from Rust. The earlier unlinked candidates remain in the registry.

Every owned function has a raw-equal window after placement. Raw-equal is not proof of
operand content ([what the operands name](../RE-001-node115-vaults-operand-content/README.md)): 256 of the 268 of the second version had masked relocation fields in an earlier registry row and got their field values from a later relocation packet, 88 of them on 2026-12-25 from packets of
audited field placement (such as [this one](../RE-001-node115-agy-vaults-relocation-fields/README.md)) that fill in the values of #115. Only 12 never had a mask. [open.tsv](open.tsv), the list of
owned functions without such a window, is empty. That is a statement about code bytes, not about the parts listed under "The other parts".
[inventory.tsv](inventory.tsv) gives decision, rule, strength and evidence for all 2,324 functions examined.

`VoteGlobalVaultModification` is not a type of vaults. The review and an earlier table of the rules gave its 27 functions (99,352 B) to vaults. Since then
[type-owners.tsv](../RE-001-node115-function-owners/type-owners.tsv) gives the type to action-wire, because #115 reads it only inside `VoteGlobalAction`. This table
follows that. Four of the 27 (`0x203a710`, `0x2113660`, `0x39a25e0`, `0x573a440`) still have a library tag on main.

**Owner moves.** [moved.tsv](moved.tsv) lists the 95 windows that this packet moved, each with window id, old and new owner, rule, strength and evidence:
54 into vaults (54,605 B; from foundation 44, abci 3, risk 3, info-api 2, staking 2) and 41 out (18,648 B; to `foundation/vendored-crates` 17, exchange 10,
dex-registry 6, info-api 4, orderbook 3, foundation 1). They are also in [moved-windows.tsv](../RE-001-node115-function-owners/moved-windows.tsv). The three clones gained placed bodies. In the earlier moves only the owner changed, and one row
(`0x41ca680`) got the sentence about the move in its label. [vaults_moves.py](vaults_moves.py) gives earlier packets and tests the owners they were built with; three
replays and seven test files call it, and the record of `0x41ca680` in RE-001-node115-exact-copy-registration follows the move.

[moves.tsv](moves.tsv) has no outstanding changes. The [six decisions](../RE-001-i3925-vaults-clone-placement/reviewed.tsv) applied after review were the three clones in (3,055 B, from `foundation/rust-core`) and the three writers of `user_states` out (1,245 B, to
`foundation/vendored-crates`). The other 26 of the second version are done. The last three are the createVault handlers (5,382 B, to exchange, R4, probable). A weak row never changes an owner.

## What the review found, and the cause of each miss

| Miss in the first version | Cause | Now |
| --- | --- | --- |
| Readers and writers of `VoteGlobalVaultModification` had no decision of their own | listed as a lead, with no owner | action-wire by its holder, see above |
| Writers with one-letter keys (`n s m`, `f b`, `o n v l`, `v n d c l p`) left out or without proof | [scan.py](scan.py) kept no names of one letter and no operand of an instruction with a 0x66 prefix | scan.py reads both; [keys.tsv](keys.tsv) and [bodykeys.py](bodykeys.py) check stored and compared keys byte by byte |
| Readers that compare a key letter by letter counted only by their callers | no such names in the scan | keys.tsv, `read` rows |
| `Relationships` kept for vaults, later given by a table row | the holder was not looked at | orderbook, its only holder is `OrderCore` (T3) |
| Library code of one-key field writers counted | a key alone was taken as proof | `foundation/vendored-crates` (R2) |
| One list writer tagged library, its two copies vaults | each address decided alone | the three copies `0x2248b10`, `0x413fd30`, `0x52962f0` get one answer (R2b, probable) |
| Weak rows looked like proof | no strength column | columns rule and strength; weak.tsv |
| Clones of the Vault record `0x51d10d0`, `0x561de40`, `0x50f8a80` (found after the second version) | a clone holds no text, key or Location | read by hand; [the packet that shows it](../RE-001-i3925-vaults-clone-receivers/README.md) |

[differences.tsv](differences.tsv) lists the 16 differences between this fourth inventory and the December 27 `effects.tsv`.
The two now agree on `0x4e13b30`. The [boundary replay](../RE-001-i3925-vaults-library-boundaries/) supports the revised R2
readings of seven more functions still counted here (14,496 bytes). The 269 rows above describe the registered inventory
pending those moves. The nine earlier differences for three clones and six writers remain.

The second round
differed on 54 more; the third agrees with this table on all of them. Among them were 21 of the 24 functions once called equal to `0x2861470` (a visit_enum of VaultSpotMode): the bodies and their
callees are equal, but one call deeper the variant names differ. Only `0x2861470`, `0x44403d0` and `0x4d61060` reach `D` and `U`.

## Undecided

- Counted and weak, because main has them under vaults (R7): the address function `0x46dba10` that only the createVault handlers call, and the price lookup `0x3694920`; 1,048 B.
  Nothing in either body shows an owner, neither vaults nor another component. While they are undecided the identity gate of vaults is open.
- No longer undecided: the createVault handlers `0x2bdd3b0`, `0x54a45a0`, `0x54a4cb0` and vault distribution from an action (`0x2bddac0`, `0x54a53c0`, `0x54a6000`; 8,649 B, no window). They work on the
  Exchange state, so they are exchange (R4, probable; [evidence](../RE-001-i3925-vaults-handler-owners/README.md), Single decisions of the [ownership rules](../RE-001-node115-ownership-rules/rules.md)).
- The three sub-account handlers `0x285c7e0`, `0x5342e30`, `0x5343700` are no longer open: a dispatch switch selects each by the action, so they are action-dispatch.

`summary.json` lists all 24 functions without a window that use an owned one; each has a decision. Four windows registered as
`vaults/vendored-crates` or `vaults/rust-alloc` (`0x21f9730`, `0x2263f50`, `0x3dda220`, `0x415d040`) are library code and not counted.

## The other parts of the identity bar

[measure.py](measure.py) finds every branch and every rip-relative operand of the 269 functions again.

| Part | Count | Result |
| --- | ---: | --- |
| Unwind records ([unwind.tsv](unwind.tsv)) | 269 | all equal |
| `.rodata` addresses ([data.tsv](data.tsv)) | 449 | all in a registered data window |
| `.data.rel.ro` addresses | 203 | all in a registered data window |
| `.data` addresses | 6 | all in a registered data window |
| Functions called or jumped to ([calls.tsv](calls.tsv)) | 922 | all have a raw-equal or relocation-qualified window; the same limit on placed operand fields holds for them |
| Functions only taken by address | 12 | all have such a window |
| Imported functions | 4 | `_Unwind_Resume`, `bcmp`, `memcmp`, `memcpy` |
| Calls and jumps through a register or a table | 211 | no static target; not resolved |

**Not measured here:** the content of masked or placed operands. [RE-001-node115-vaults-operand-content](../RE-001-node115-vaults-operand-content/README.md) does that for the
269 functions: of 7,538 operands 4,685 are equal by content, 242 by name, and 2,611 are not shown to be right.

## How a function is decided

[features.py](features.py) and [rules.py](rules.py) are the files of the [bridge inventory](../RE-011-i3917-bridge-binary-inventory/README.md), unchanged.
[scan.py](scan.py) is that of the assets inventory with names of one letter added. [spec.py](spec.py) and [anchors.tsv](anchors.tsv) hold what is special to vaults.
They decode all 135,313 functions once and do not read the registry. [inventory.py](inventory.py) examines their candidates, every
function whose users are all in vaults at any depth, and every window registered under vaults:

1. `vaults` (R1, R5a) if its derive or expecting text names only types of vaults, all its first-party Locations are in l1/src/vault/ or
   l1/src/sub_account.rs, a closure packet shows what it does (anchors), or it uses the keys or variant names of one type together (keys.tsv).
2. [decisions.tsv](decisions.tsv) holds the decisions made by reading, with rule and strength. Each states what the call graph must show, and
   the script refuses the decision if it shows something else.
3. `library` (R2) if main tags it as a dependency and rule 1 does not apply, for drop glue, for writers of one key, and for serde code that only hands a visitor on.
4. A function registered under vaults without a name of its own stays, as weak (R7).
5. Maps and rows of a Vault or its user state are foundation (R3), as every L1Map reader.
   `undecided` otherwise, with what would decide it.

## Observed, inferred, open

- Observed: extents, call edges, texts, Locations, field names, references, and the verdicts of the committed comparisons.
- Inferred: ownership; that the enum with the variants `D` and `U` is VaultSpotMode (three functions pass that name with both variants); that the
  functions in keys.tsv are of the type named there (the readers of the same types accept the one-letter keys and hold the long ones).
- Not searched as a class: comparison, clone and other derived code of the types of vaults that holds no text, key or Location. Three clones of Vault are in; the clones of lists
  of SubAccount (`0x4e019f0`, `0x5ab77a0`, `0x5b4a120`, `0x5b52f70`, now rust-alloc and vendored-crates) are leads.
- A function reached only through a register, without a name, would be missed.
- Data: only the objects that code refers to directly are listed, not what their pointers lead to. "In a data window" means that a registered,
  authenticated comparison covers the address, not that the whole object of the source is known.
- Recorded owner, compare state and data windows are those of main on 2026-12-26. `--check` does not need the byte index.

## Reproduce

Python 3.12 with capstone. The first run decodes the binary (about two minutes) into `work/vaults-binary-inventory/`.

```
python3 research/work-items/RE-001-node115-vaults-binary-inventory/inventory.py --check
python3 research/work-items/RE-001-node115-vaults-binary-inventory/measure.py --check
python3 tools/run_tests.py --only tests/test_vaults_binary_inventory_115.py
```

[offline.log](offline.log) is the output of the two checks. They compare the extents with a second reader and the operands with a second
decode, decide every function again and run the corruption controls.
