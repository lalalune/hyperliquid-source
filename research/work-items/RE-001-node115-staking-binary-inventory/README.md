# RE-001 #3928: function list of staking, decided from the binary

- Component: `staking` (#3928). No gate changes and no window moves. Nothing is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
  The binary is read as data and never run.
- Question: which functions make up staking, if the list is not taken from the registry, and what does the identity bar of
  [RE-015 constants](../RE-015-node115-constants-denominator/README.md) still miss for them?

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| Registered under staking, dependency tags included | 789 | 1,241,439 |
| of these, not staking by the evidence of the binary | 165 | 93,670 |
| of these, owned | 624 | 1,147,769 |
| Owned, but registered under another owner | 276 | 271,221 |
| Owned, without a registered window | 4 | 13,465 |
| **Owned** | **904** | **1,432,455** |

Of the 904, 360 are raw-equal, 540 are equal outside relocation fields and 4 have no window. Seven of the 904 are undecided (below).
[inventory.tsv](inventory.tsv) gives the decision and the evidence for all 11,845 functions examined. Most of them are library code or generics
of foundation that staking calls.

**Owned, without a window** ([open.tsv](open.tsv)):

| Function | Bytes | What it is | Evidence |
| --- | ---: | --- | --- |
| `0x3c3d480` | 8,082 | validator lifecycle: register, change of the profile or signer, unregister, jail on unregister | RE-008-node115-staking-closure; RE-001-node115-open-lead-rulings (strong); it lies between the staking functions owner_of and lock_account |
| `0x3691520` | 2,964 | vote of a validator in ValidatorL1VoteTracker with the weights by signer | RE-001-node115-open-lead-rulings (strong) |
| `0x25d9810` | 1,248 | JSON writer of StakingLink (TradingUser, StakingUser) | its variant names, which only this type has |
| `0x3c322c0` | 1,171 | MessagePack writer of Proposal (title, description, end, votes, proposer) | its keys; the only path up is the sequence of the proposals of CStaking; it lies between two other writers of Proposal |

No registered window of an owned function is unmatched or differs outside relocation fields.

**Owned, registered elsewhere** (276, with a proposal per function in [moves.tsv](moves.tsv)):

| Owner on main | Functions | What |
| --- | ---: | --- |
| foundation, tagged as vendored crate | 119 | serde_json and rmp-serde generics that hold the derive text or the field names of a staking type |
| abci | 65 | serialize_field instances with a key that only CStaking has, and writers of staking types |
| action-wire | 43 | readers and writers of CValidatorProfile, VoteChoice, ProposalCategory and ActionTracker |
| foundation | 27 | readers of StakingLinkTracker, RetiredSigner and the UserState of CStaking (fields `b` and `l`) |
| bridge | 11 | readers and writers of PendingWithdrawals, TotalWithdrawal and CWithdrawal |
| consensus | 10 | readers of VoteChoice and ProposalCategory, writers of RetiredSigner and CWithdrawal |
| risk | 1 | expecting text of the UserState of CStaking |

Twelve more owned functions have the staking owner with the tag of a vendored crate; they hold derive texts of staking types and would lose the tag.

**Registered under staking, owned by somebody else** (165):

| Owner by the evidence | Functions | What |
| --- | ---: | --- |
| library | 64 | 39 rows that carry a dependency tag on main; without a tag there: 11 drop glue, 11 collect_seq, 3 slice helpers |
| action-wire | 50 | payloads of CValidatorAction, CSignerAction and ValidatorL1VoteAction, and the record {profiles, epoch} |
| foundation | 26 | L1Map iter, from_iter and split_off; writers of LatestValue; Debug of User |
| exchange | 15 | 13 readers and writers of Aqav2Role; 2 functions that look for a user in the whole Exchange |
| transport | 5 | writers of NodeIp |
| info-api | 2 | writers of reply records |
| vaults | 2 | writers of ParentVaultState |
| consensus | 1 | writer of the field current_stakes of ConsensusStatus |

## Undecided

- Counted, because main has them under staking: the body of the TokenDelegate request `0x2c68bb0` and `0x55f4020`; the state of a delegator
  for the EVM RPC `0x2c68e80` and `0x3d1ea50`; admission by signer class and active validators `0x2bdb230`, `0x4d907c0`, `0x4d909b0`.
- Not counted, without a window: `0x36cb1b0` (599 B, decimal text with bounds; it lies beside the snapshot store of staking, but only code with a
  Location of dex_registry calls it) and `0x41f9720` (1,012 B, weighted middle of the validator votes; it lies among functions of qtys).

Each row says what would decide it. `summary.json` also lists the 51 functions without a window that are not staking and use an owned function; each has a
decision in [decisions.tsv](decisions.tsv). Where no Location or name shows the owner, the reason calls it an inference.

## The other parts of the identity bar

[measure.py](measure.py) finds every branch and every rip-relative operand of the 904 functions again.

| Part | Count | Result |
| --- | ---: | --- |
| Unwind records ([unwind.tsv](unwind.tsv)) | 904 | 850 equal, 29 differ in padding only, 25 without a verdict, 0 different |
| `.rodata` addresses ([data.tsv](data.tsv)) | 1,369 | 1,325 in a registered data window, 44 not |
| `.data.rel.ro` addresses | 358 | 346 in a registered data window, 12 not |
| `.data` addresses | 8 | all in a registered data window |
| Functions called or jumped to ([calls.tsv](calls.tsv)) | 2,679 | 2,675 have an exact or relocation-qualified window; `0x21fbc60`, `0x413a030`, `0x417d5a0`, `0x52a1d50` have none (rmp-serde collect_seq) |
| Functions only taken by address | 10 | all have such a window |
| Imported functions | 4 | `_Unwind_Resume`, `bcmp`, `memcmp`, `memcpy` |
| Calls and jumps through a register or a table | 672 | no static target; not resolved |

- Without an unwind verdict in the shared ledgers: `0x1ea22a0`, `0x1f31850`, `0x1f9ad20`, `0x2012290`, `0x20ac350`, `0x241d410`, `0x25d9350`,
  `0x25d9810`, `0x275c7a0`, `0x2770770`, `0x3690580`, `0x3691520`, `0x36c8a10`, `0x36c93c0`, `0x39cf110`, `0x3a5c4e0`, `0x3c322c0`, `0x3c3c260`,
  `0x3c3d480`, `0x408c260`, `0x40daed0`, `0x4224b30`, `0x51a9130`, `0x520cd30`, `0x56d4d90`. Some of them may be compared inside their own packets;
  only the ledgers that `tools/unwind_registry.py` reads count here. `measure.json` lists the 29 that differ in padding.
- The 56 data addresses without a window are the rows of data.tsv with an empty `window`: texts of field names, `struct X with n elements` strings and
  jump tables or constants. The 12 in `.data.rel.ro` are one string slice each.

## How a function is decided

[features.py](features.py) and [rules.py](rules.py) are the files of the [bridge inventory](../RE-011-i3917-bridge-binary-inventory/README.md),
unchanged. [scan.py](scan.py) is changed: it also reads short MessagePack strings that are stored as one constant (names of one letter among them) and
the operands of instructions with a 0x66 prefix, which the other inventories leave out. [spec.py](spec.py) and [anchors.tsv](anchors.tsv) hold what is special to staking. These files decode all 135,313
functions and do not read the registry. [inventory.py](inventory.py) examines their candidates, every function whose users are all in staking at
any depth, every window registered under staking, and every function without a window that uses an owned one:

1. `staking` if its derive or expecting text names only types of staking, all its first-party Locations are in l1/src/staking.rs or
   l1/src/c_staking/, a closure packet or ruling shows what it does (anchors), it uses the field or variant names of one type together, or
   it is a serialize_field instance with a key that only serializers of staking call. Serde code belongs to the owner of the type, also when it is an
   instance of a serde_json or rmp-serde generic.
2. [decisions.tsv](decisions.tsv) holds the decisions made by reading. Each states what the call graph must show, and the script refuses
   the decision if it shows something else.
3. `library` if main tags it as a dependency and rule 1 does not apply. This includes the default visitor methods of serde that only pass the
   expecting text of a type. Drop glue and collect_seq instances without a name are library as well.
4. A function registered under staking without a name of its own stays if every path up the call graph ends in staking. For 45 field visitors
   the evidence also gives the names they compare byte by byte.
5. Maps and rows are foundation, as every L1Map reader; payloads of actions are action-wire; signature trackers are l1-shared.
   `undecided` otherwise, with what would decide it.

Seeds and rulings used: RE-008-node115-staking-closure and the staking packets named in anchors.tsv, RE-001-node115-function-owners with its
type-owners.tsv, RE-001-node115-open-lead-rulings, RE-001-node115-vaults-binary-inventory, and the rulings of 2026-12-25 on the claims of
action-wire, bridge, fees and transport. Every ruling that names staking is followed. The bridge inventory gives six writers and removers of the
jailing vote tracker (`0x28a05e0`, `0x367e9f0`, `0x3680a10`, `0x3689390`, `0x529b7a0`, `0x536a1f0`) to staking; the rulings answer no, and they are l1-shared here.

## Observed, inferred, open

- Observed: extents, call edges, texts, Locations, field names, references, and the verdicts of the committed comparisons.
- Inferred: ownership. That a function reached from staking alone is staking code; that the UserState with the fields `b` and `l` is the one of
  CStaking (only the readers of CStaking reach its readers); the owners of functions that name no type and no file.
- Two readers that main labels `Deserialize for MarginMode` (`0x241ddb0`, `0x3c33150`) read VoteChoice: they call the variant reader with yes, no and abstain.
- 131 of the proposed moves (119 from foundation, 12 inside staking) take a dependency tag off a row. That changes the totals of foundation and of the library code, and is for a coordinator to decide.
- The seven undecided functions are in the count of 904. Without them it is 897 functions.
- A function reached only through a register, without a name, would be missed.
- Data: only the objects that code refers to directly are listed, not what their pointers lead to. "In a data window" means that a registered,
  authenticated comparison covers the address, not that the whole object of the source is known.
- The recorded owner, compare state and data windows are those of main on 2026-12-25 (commit `d2d1ec1f4d`). `--write` reads the code windows only,
  because at that commit the pinned digest of one evidence file of the data registry was stale. `--check` needs no code registry.

## Reproduce

Python 3.12 with capstone. The first run decodes the binary (about two minutes) into `work/staking-binary-inventory/`.

```
python3 research/work-items/RE-001-node115-staking-binary-inventory/inventory.py --check
python3 research/work-items/RE-001-node115-staking-binary-inventory/measure.py --check
python3 tools/run_tests.py --only tests/test_staking_binary_inventory_115.py
```

[offline.log](offline.log) is the output of the two checks. They compare the extents with a second reader and the operands with a second
decode, decide every function again and run nine corruption controls.
