# RE-001 #3928: function list of staking, decided from the binary

- Component: `staking` (part of #3928). No gate changes and no owner changes with this version. Nothing is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
  The binary is read as data and never run.
- Question: which functions make up staking, if the list is not taken from the registry, and what does the identity bar of
  [RE-015 constants](../RE-015-node115-constants-denominator/README.md) still miss for them?
- Fourth version, 2026-12-26: measured again on main after the last two functions were matched; 48 of the 84 undecided functions are decided (10 of them only as "not staking"), `0x3676a30` leaves the
  list, the unwind citations of three functions are corrected, and the content of the operands is counted. It follows the
  [ownership rules](../RE-001-node115-ownership-rules/rules.md) (R1 to R7, T1 to T4) and an independent review of the first version.
- **The identity bar is not met.** What is missing is listed under [What is missing](#what-is-missing).

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| **Owned** | **833** | **1,430,733** |
| of these, proved by a type, key set, Location or receiver (strong) | 693 | 1,253,268 |
| probable | 121 | 164,665 |
| weak: nothing in the body shows the owner, they stay as on main ([weak.tsv](weak.tsv)) | 19 | 12,800 |
| Registered under staking, without a dependency tag | 768 | 1,239,614 |

On main 753 of the 833 are raw-equal and 80 are equal outside relocation fields. None is without a window ([open.tsv](open.tsv) is empty): `0x3691520` (2,964 B) and `0x469fe90`
(1,114 B), open in the version before, are matched and equal outside relocation fields. Raw-equal is not proof of operand content: many of these windows got their relocation
field values from the target. By the decision of the project owner of 2026-12-17 they count as raw-equal.
[inventory.tsv](inventory.tsv) gives decision, rule, strength and evidence for all 11,858 functions examined.

**Owner moves.** [moved.tsv](moved.tsv) lists the 44 windows (92,118 B) that the third version moved: 42 into staking (from abci 28, `staking/vendored-crates` 12, action-dispatch 2) and
2 out (to info-api). They are also in [moved-windows.tsv](../RE-001-node115-function-owners/moved-windows.tsv). Only the owner changed. [staking_moves.py](staking_moves.py) gives the
owners from before.

**Still to make** ([moves.tsv](moves.tsv)): 261, each with rule, strength and evidence. All touch a component that other work owns and wait for its yes: 163 in (from
`foundation/vendored-crates` 85, action-wire 40, foundation 27, consensus 10, risk 1), 98 out (to action-wire 27, foundation 27, `foundation/vendored-crates` 15, exchange 13,
`foundation/rust-core` 11, transport 3, consensus 1, l1-shared 1). So **670 of the 833 owned windows are registered under staking**. A weak row never changes an owner.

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

[effects.tsv](../RE-001-node115-ownership-rules/effects.tsv) of the rules gives staking the same functions and `0x3676a30`; [differences.tsv](differences.tsv) says why that one is
different here. Where that file calls a row weak, this table often has a key set for it, so its weak rows are 19 and not 144.

## The 84 functions that were undecided

Each stands in [decisions.tsv](decisions.tsv) with its reason. Weak rows prove no owner.

| Now | Functions | By what |
| --- | ---: | --- |
| staking, probable | 1 | `0x518c2b0`, an equal body of `0x275c7a0` and `0x3690580`, which write the key of ActionTracker |
| l1-shared, probable | 1 | `0x3676a30` takes a key out of a raw signature tracker; its caller hands the same address to `0x368fa30` (l1/src/raw_signature_tracker.rs:231). Registered under staking; the move waits for l1-shared |
| exchange 16, action-dispatch 7, node-runtime 3, strong or probable | 26 | the inventory of that component counts them: by the struct name, the state Exchange as receiver, own lines, or the selector of the action |
| foundation, probable | 3 | visitors of base with the text `duplicate key` |
| library, probable | 7 | serde collect_seq without a first-party line, text, key or type name |
| not staking, owner weak | 10 | action-dispatch 3, assets 2, action-wire 2, abci 1 as on main; two starts of the node with lines of node-runtime and consensus |
| **counted and weak** | **19** | main has them under staking and nothing in the body shows an owner |
| **undecided, not counted** | **17** | no window; only callers or place speak for an owner, and none of them for staking |

What is missing for the 19 counted ones:

- `0x37c0a80` `0x37c2600` `0x3d3bb60` `0x3d6e9d0` `0x3d6f520` `0x4230410` (iterators over jail votes) and `0x38781c0` `0x3878630` `0x454eeb0` `0x454f870` (retain by time): library code with a closure of
  l1/src/c_staking/jailing.rs inlined. Rule R2b needs a line, key or type in the closure; the bodies have none. Only their callers have lines of jailing.rs.
- `0x422e0f0` `0x4351520` `0x4351de0`: sums of stakes over an iterator. The line of l1/src/staking.rs is an argument from the caller. A type of the row is missing.
- `0x2bdb230` `0x4d907c0` `0x4d909b0`: admission of an action by signer class and active validators; may belong to action-wire or action-dispatch. No line, key or receiver.
- `0x422c320`: the bucket guard of base with the reward stage inside, whose only line is base/src/bucket_guard.rs:118. `0x3c3a010`: makes the tracker `jail vote tracker`, a type of
  l1-shared with a name of staking. `0x3d1ea50`: 29 bytes that write a default value.

**No evidence in the binary is known that would settle these 19.** They need a ruling (is library code with a silent closure filed under its only caller, or under its crate?), or they stay weak.

The 17 are `0x22ed900` `0x2705280` `0x5865d80` `0x5867480` (lead abci), `0x2d3cc30` (action-wire), `0x2d40ae0` `0x2d417c0` `0x592fd30` `0x59308b0` `0x59316a0` `0x5932490` (order batches: exchange or
orderbook), `0x543d120` `0x5b2aa70` (consensus), `0x422d420` (foundation; its closure calls the median `0x452aec0`), `0x36cb1b0`, and `0x2ce61a0` `0x5673040` (two copies of a clone). `0x36cb1b0`
(599 B, decimal text with bounds, beside the snapshot store) is the only one whose place fits staking.

## The other parts of the identity bar

[measure.py](measure.py) finds every branch and every rip-relative operand of the 833 functions again.

| Part | Count | Result |
| --- | ---: | --- |
| Unwind records ([unwind.tsv](unwind.tsv)) | 833 | 806 equal, 27 differ in padding only, 0 without a verdict |
| `.rodata` addresses ([data.tsv](data.tsv)) | 1,354 | 1,348 in a registered data window, 6 not |
| `.data.rel.ro` addresses | 364 | 364 in a registered data window, 0 not |
| `.data` addresses | 8 | 8 in a registered data window, 0 not |
| Functions called or jumped to ([calls.tsv](calls.tsv)) | 2,613 | 2,023 raw-equal, 590 equal outside relocation fields, 0 without a window |
| Functions only taken by address | 10 | 0 without a window |
| Imported functions | 4 | `_Unwind_Resume`, `bcmp`, `memcmp`, `memcpy` |
| Calls and jumps through a register or a table | 693 | no static target; not resolved |

- `0x1f9ad20`, `0x25d9810` and `0x3c322c0`: the version before cited a sweep that is not on main. They are measured now: `0x25d9810` and `0x3c322c0` compiled again and
  equal in [RE-002-i11364-unwind-sweep-staking-last](../RE-002-i11364-unwind-sweep-staking-last/README.md), `0x1f9ad20` equal in
  [RE-002-i11364-unwind-sweep-staking-list](../RE-002-i11364-unwind-sweep-staking-list/README.md), from the record bytes that its packet kept.
- Padding only means that the four bytes at the end of an object file occur on one side
  ([why](../RE-002-node115-unwind-comparison/README.md#four-extra-padding-bytes-mark-the-end-of-an-object-file)): `0x241d7d0` `0x2c68bb0` `0x2c7a9d0` `0x3691520` `0x36c8780` `0x36ca5b0` `0x36cab90` `0x37c0a80` `0x3be6f50` `0x3c34fd0` `0x3c374e0` `0x3c38c90` `0x3c3a3f0` `0x3c3cfc0` `0x3c3d240` `0x3c3f780` `0x3d5d540` `0x3d5dfb0` `0x3d6eee0` `0x3d70a50` `0x3dc9ec0` `0x3dd9480` `0x42242b0` `0x469b540` `0x55f3d50` `0x55f4020` `0x5612500`.
- The 6 data addresses without a window (rows of data.tsv with an empty `window`) are parts of three texts: `0x79d37c` `l1_vote_tracker` (`0x3691520`), `0x7db46e` `0x7db47e` `0x7db48b` "Trading user must
  request before staking user" (`0x469fe90`), `0x5d3f42` `0x5d3f45` `vas` and `qsf` (`0x1f9ad20`). The harnesses spell these texts as they were read from #115, so a window over them would not be
  independent. No other source of the texts is known.

## Content of the operands

[operands.py](operands.py) applies the judge of [RE-001-node115-five-operand-audit](../RE-001-node115-five-operand-audit/README.md) to the 833 functions: does any packet record what its own compiled object holds
where an operand reaches `.rodata`, `.data.rel.ro`, `.data` or `.bss`, and does #115 hold the same? Per function in [operands.tsv](operands.tsv), totals in [operands.json](operands.json).

| Data operands (functions) | raw-equal | equal outside relocation fields | all |
| --- | ---: | ---: | ---: |
| functions | 753 | 80 | 833 |
| all data operands | 6,757 | 1,103 | 7,860 |
| recorded and equal | 2,609 (381) | 92 (20) | 2,701 |
| a panic Location or source path, other path or line | 166 (57) | 0 | 166 |
| recorded and different | 0 | 51 (25) | 51 |
| **not recorded** | **3,982 (398)** | **960 (76)** | **4,942** |

- The audit of 2026-12-25 had 5,278 not recorded and 77 different, over 997 windows. The list is shorter now, so the two totals are not a measure of repairs.
- **By the owner's final decision** the raw-equal windows count although fields were filled from #115. So their 3,982 unrecorded operands do not keep the gate open; they stay a stated limit.
- The decision does not cover the 80 windows that are only equal outside relocation fields. They hold 960 unrecorded and 51 different data operands, and calls whose compiled
  callee is not recorded either. 78 of the 80 are registered under another owner or a dependency tag; `0x3691520` and `0x469fe90` are the other two.
- The 51 different ones are generic record names (`struct S2`) and other names (`Withdrawal`, `LockedWei`) in 25 windows. [RE-001-node115-five-record-names](../RE-001-node115-five-record-names/README.md) has
  compiled all 25 with the names of #115 already, raw-equal. Those bodies are not registered: the rows stand under `foundation/vendored-crates`, which other work owns.
- Not counted here: whether a called function is the one that the source calls. `calls.tsv` shows only that the function at the address has a window.

## What is missing

1. Function list: 19 counted functions without a proved owner, 17 undecided ones that are not counted, 261 owner moves that wait for other components.
2. Operands of the 80 windows that are equal only outside relocation fields (above).
3. Windows: none is missing. 4. Callees: none is without a window.
5. Data: 6 addresses in three texts.
6. Unwind: complete, 27 times with the padding of an object end. 7. Calls through a register or table (693) are not resolved.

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
- Recorded owner, compare state and data windows are those of main at 1ee5d0a491 (2026-12-26). `--check` does not need the byte index.

## Reproduce

Python 3.12 with capstone. The first run decodes the binary (about two minutes) into `work/staking-binary-inventory/`.

```
python3 research/work-items/RE-001-node115-staking-binary-inventory/inventory.py --check
python3 research/work-items/RE-001-node115-staking-binary-inventory/measure.py --check
python3 research/work-items/RE-001-node115-staking-binary-inventory/operands.py --check
python3 tools/run_tests.py --only tests/test_staking_binary_inventory_115.py
```

[offline.log](offline.log) is the output of the checks. They compare the extents with a second reader and the operands with a second decode, decide every function again and run the corruption controls.
