# RE-001 #3928: function list of staking, decided from the binary

- Component: `staking` (part of #3928). No gate changes. 44 windows change their owner. Nothing is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
  The binary is read as data and never run.
- Question: which functions make up staking, if the list is not taken from the registry, and what does the identity bar of
  [RE-015 constants](../RE-015-node115-constants-denominator/README.md) still miss for them?
- Third version, 2026-12-26: the list is that of 2026-12-25; 44 owner moves are made and the other parts are measured again. It follows the [ownership rules](../RE-001-node115-ownership-rules/rules.md) (R1 to R7, T1 to T4) and an independent review.

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| **Owned** | **834** | **1,431,247** |
| of these, proved by a type, key set, Location or receiver (strong) | 693 | 1,253,268 |
| probable | 120 | 163,824 |
| weak: nothing in the body shows the owner, they stay as on main ([weak.tsv](weak.tsv)) | 21 | 14,155 |
| Registered under staking, without a dependency tag, after the moves below | 766 | 1,235,536 |

On main 742 of the 834 are raw-equal and 90 are equal outside relocation fields; 2 have no window. Raw-equal is not proof of operand content:
many of these windows got their relocation field values from the target. [inventory.tsv](inventory.tsv) gives decision, rule, strength and evidence for all 11,858 functions examined.

**Owned, without a window** ([open.tsv](open.tsv)):

| Function | Bytes | What it is | Evidence |
| --- | ---: | --- | --- |
| `0x3691520` | 2,964 | vote of a validator in ValidatorL1VoteTracker with the weights by signer | RE-001-node115-open-lead-rulings (strong) |
| `0x469fe90` | 1,114 | a staking user confirms a link: method of StakingLinkTracker | its receiver is the field `staking_link_tracker` of Exchange; it calls the insert `0x3ce1080`, whose only other caller is its sibling `0x469fa60` |

**Owner moves.** [moved.tsv](moved.tsv) lists the 44 windows (92,118 B) that this version moved: 42 into staking (from abci 28, `staking/vendored-crates` 12, action-dispatch 2) and
2 out (to info-api). They are also in [moved-windows.tsv](../RE-001-node115-function-owners/moved-windows.tsv). Only the owner changed. [staking_moves.py](staking_moves.py) gives the
owners from before.

**Still to make** ([moves.tsv](moves.tsv)): 260, each with rule, strength and evidence. All touch a component that other work owns and wait for its yes: 163 in (from
`foundation/vendored-crates` 85, action-wire 40, foundation 27, consensus 10, risk 1), 97 out (to action-wire 27, foundation 27, `foundation/vendored-crates` 15, exchange 13,
`foundation/rust-core` 11, transport 3, consensus 1). So **669 of the 832 owned windows are registered under staking**. A weak row never changes an owner.

41 more windows are registered as staking with a dependency tag and are not counted: library code, drop glue, writers of one key. `summary.json` lists them.

## What the review found, and the cause of each miss

| Miss in the first version (904 functions, 1,432,455 B) | Cause | Now |
| --- | --- | --- |
| The two methods of StakingLinkTracker `0x469fe90`, `0x469fa60` were not listed | they hold no type name, and no owned function calls them or is called by them | staking by the receiver (Exchange+0x40a0, the address that the Exchange writer gives to `staking_link_tracker`), in [decisions.tsv](decisions.tsv) |
| 12 field visitors and row writers were called library (EpochValues, EpochTracker, CValidatorProfile, StakingLink) | names compared byte by byte were read only where main already said staking; names split over two immediates were not joined; two rows of decisions.tsv went against rule 1 | [bodykeys.py](bodykeys.py) reads stored and compared keys in every candidate, [keys.tsv](keys.tsv) lists them |
| 84 writers of one key counted, 14 others not | a key alone was taken as proof, but only for keys in a hand list | none counts: `foundation/vendored-crates` (R2). The one that main has under staking is `0x282fc30` |
| Three copies of the TokenDelegate body, two answers | each address decided alone | `0x2c68bb0`, `0x55f3d50`, `0x55f4020` are staking (probable), by the functions of CStaking they work through |
| `0x422a630` counted | only its callers were looked at | foundation (R3): its Location is base/src/bucket_guard.rs and nothing of staking stands in the body |
| Weak rows looked like proof | no strength column | columns rule and strength; weak.tsv |

[effects.tsv](../RE-001-node115-ownership-rules/effects.tsv) of the rules gives staking the same 834 functions; [differences.tsv](differences.tsv) is empty. Where that file calls a row weak, this
table often has a key set for it, so its weak rows are 21 and not 144.

## Undecided

- Counted and weak, because main has them under staking: the 21 rows of weak.tsv. Three of them (`0x2bdb230`, `0x4d907c0`, `0x4d909b0`) admit an action by signer class and
  active validators and may belong to action-wire.
- Not counted, but close to staking: `0x36cb1b0` (599 B, decimal text with bounds, beside the snapshot store) and `0x41f9720` (1,012 B, weighted middle of the
  validator votes; main has it under abci). The first has no window. If they are staking, the count is 836.
- `summary.json` lists all 63 undecided functions that are not counted. Most are drop glue and wrappers of actions, and each row says what would decide it.

## The other parts of the identity bar

[measure.py](measure.py) finds every branch and every rip-relative operand of the 834 functions again.

| Part | Count | Result |
| --- | ---: | --- |
| Unwind records ([unwind.tsv](unwind.tsv)) | 834 | 805 equal, 27 differ in padding only, 2 without a verdict |
| `.rodata` addresses ([data.tsv](data.tsv)) | 1,354 | 1,344 in a registered data window, 10 not |
| `.data.rel.ro` addresses | 364 | 364 in a registered data window, 0 not |
| `.data` addresses | 8 | 8 in a registered data window, 0 not |
| Functions called or jumped to ([calls.tsv](calls.tsv)) | 2,620 | 1,701 raw-equal, 919 equal outside relocation fields, 0 without a window |
| Functions only taken by address | 10 | 0 without a window |
| Imported functions | 4 | `_Unwind_Resume`, `bcmp`, `memcmp`, `memcpy` |
| Calls and jumps through a register or a table | 693 | no static target; not resolved |

- Without a verdict: `0x3691520` and `0x469fe90`, the two functions without a window.
- Padding only means that the four bytes at the end of an object file occur on one side
  ([why](../RE-002-node115-unwind-comparison/README.md#four-extra-padding-bytes-mark-the-end-of-an-object-file)): `0x241d7d0` `0x2c68bb0` `0x2c7a9d0` `0x3676a30` `0x36c8780` `0x36ca5b0` `0x36cab90` `0x37c0a80` `0x3be6f50` `0x3c34fd0` `0x3c374e0` `0x3c38c90` `0x3c3a3f0` `0x3c3cfc0` `0x3c3d240` `0x3c3f780` `0x3d5d540` `0x3d5dfb0` `0x3d6eee0` `0x3d70a50` `0x3dc9ec0` `0x3dd9480` `0x42242b0` `0x469b540` `0x55f3d50` `0x55f4020` `0x5612500`.
- The 10 data addresses without a window (rows of data.tsv with an empty `window`): 7 belong to the two functions without a window (`0x4591c0` `0x4592f0` `0x79d37c` `0x79dcf8` to
  `0x3691520`; `0x7db46e` `0x7db47e` `0x7db48b` to `0x469fe90`), `0x5d3f42` and `0x5d3f45` to `0x1f9ad20`, `0x5ed154` to `0x245b570`.

**Not measured here:** the content of masked or placed operands. A window whose operand values were filled in from #115, or whose content no packet recorded, counts as open there.

## How a function is decided

[features.py](features.py) and [rules.py](rules.py) are the files of the [bridge inventory](../RE-011-i3917-bridge-binary-inventory/README.md), unchanged. [scan.py](scan.py) also reads names of
one letter and the operands of instructions with a 0x66 prefix. [spec.py](spec.py) and [anchors.tsv](anchors.tsv) hold what is special to staking. These files decode all 135,313 functions once and
do not read the registry. [inventory.py](inventory.py) examines their candidates, every function whose users are all in staking at any depth, every window registered under staking, and every
function without a window that uses an owned one:

1. `staking` (R1, R4, R5a) if its derive or expecting text names only types of staking, all its first-party Locations are in l1/src/staking.rs or l1/src/c_staking/, a closure packet or
   ruling shows what it does (anchors), or it uses the keys or variant names of one type together (keys.tsv).
2. decisions.tsv holds the decisions made by reading, with rule and strength. Each states what the call graph must show, and the script refuses the decision if it shows something else.
3. `library` (R2) if main tags it as a dependency and rule 1 does not apply, for drop glue, for writers of one key, and for serde code that only hands a visitor on.
4. A function registered under staking without a name of its own stays, as weak (R7).
5. Maps and rows are foundation (R3), as every L1Map reader. `undecided` otherwise, with what would decide it.

## Observed, inferred, open

- Observed: extents, call edges, texts, Locations, field names, references, and the verdicts of the committed comparisons.
- Inferred: ownership; that the UserState with the fields `b` and `l` is the one of CStaking (only readers of CStaking reach its readers); that the writers of one-letter names in keys.tsv are of the
  type named there (`checks.py` shows that a reader with the derive text of that type accepts the same letters).
- Not searched: comparison, clone and other derived code of the types of staking that holds no text, key or Location.
- A function reached only through a register, without a name, would be missed.
- Data: only the objects that code refers to directly are listed, not what their pointers lead to. "In a data window" means that a registered, authenticated comparison covers the address, not that
  the whole object of the source is known.
- Recorded owner, compare state and data windows are those of main on 2026-12-26, with the 44 moves applied. `--check` does not need the byte index.

## Reproduce

Python 3.12 with capstone. The first run decodes the binary (about two minutes) into `work/staking-binary-inventory/`.

```
python3 research/work-items/RE-001-node115-staking-binary-inventory/inventory.py --check
python3 research/work-items/RE-001-node115-staking-binary-inventory/measure.py --check
python3 tools/run_tests.py --only tests/test_staking_binary_inventory_115.py
```

[offline.log](offline.log) is the output of the two checks. They compare the extents with a second reader and the operands with a second decode, decide every function again and run the corruption controls.
