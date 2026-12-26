# RE-001 #3914: function list of l1-shared, decided from the binary

- Component: `l1-shared` (part of #3914). No gate changes. Nothing is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
  The binary is read as data and never run.
- Question: which functions make up l1-shared if registration counts for nothing, and what does the identity bar of
  [RE-015 constants](../RE-015-node115-constants-denominator/README.md) still miss for them?
- Second version of 2026-12-25. It follows the [ownership rules](../RE-001-node115-ownership-rules/rules.md) (R1 to R7) and an independent review.

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| **Owned**, each by strong or probable evidence of its own | **923** | **1,575,754** |
| of these, strong | 421 | 782,740 |
| probable | 502 | 793,014 |
| **On hold**: registered under l1-shared, no evidence for any owner ([on-hold.tsv](on-hold.tsv)) | 55 | 47,837 |
| Undecided, not registered here ([undecided.tsv](undecided.tsv)) | 57 | 202,381 |

The first version owned 815 functions, 112 of them only because main registers them so. That reason is gone: 73 of the 112 now have evidence of their own, 39 do not.

| Rule | Functions | Bytes | Evidence |
| --- | ---: | ---: | --- |
| R1 | 817 | 1,338,862 | derive text, type name, or the whole field or variant set of a type |
| R4 | 50 | 89,006 | the receiver: layout of `RawSignatureTracker`, `ValueState` or `AgentTracker` |
| R5a | 36 | 105,843 | panic Location in a file of l1-shared |
| R2b | 15 | 29,202 | library loop with a closure of l1-shared inlined |
| P | 5 | 12,841 | published ruling (four BOLE functions, `0x367e9f0`) |

Of the 923, 741 are raw-equal, 169 are equal outside relocation fields, and **13 (75,231 B) have no window**: [open.tsv](open.tsv). No owned window differs in
length or is labelled unmatched. [inventory.tsv](inventory.tsv) has decision, rule, strength and evidence of all 10,237 functions examined.

696 of the raw-equal windows were equal outside relocation fields before; other packets then wrote the addresses of #115 into those fields. That does not show that an
operand is right: the row Data operands below counts these fields as open until a record of the compiled object shows them.

## The quorum tests

`0x3686d90` and `0x36872c0` were on hold, because only the add methods of the tracker call them. Their bodies decide it. Each walks two maps of its first argument, at
+0 and +0x20, with rows of 104 and 72 bytes (`0x3686d90`) and of 32 and 0 bytes (`0x36872c0`). The writers `0x36799d0` and `0x367b220`, which store the keys
`vks` and `hvs`, walk maps at the same offsets with the same row sizes. So the receiver is a `ValueState`: l1-shared, R4, strong. The same test settles `0x36874e0`, `0x3687710`,
`0x3686fc0`, `0x28a9b70`, `0x5373ab0`, `0x28a9db0` and `0x5373810`. `0x28aa050` has the layout, but no writer has its row sizes (96 and 96): probable. `0x3686d90` and
`0x36872c0` are registered under bridge, which another session works on, so they are proposed and not moved.

## What the review found, and the cause of each miss

| Miss in the first version | Cause | Now |
| --- | --- | --- |
| Field readers of owned types left out, or kept only because they are registered | only keys that stand whole in one operand were found | [bodykeys.py](bodykeys.py) joins keys that are stored or compared in parts, and reads byte-by-byte compares. It also finds 21 more readers of `UniqueKeyState`, `ValueState` and `RawSignatureTracker` |
| Writers with keys of one letter (`v a`, `n v a`, `q i`, `o p`) without proof | no names of one letter; operands of instructions with a 0x66 prefix were lost | [scan.py](scan.py), as corrected in the vaults inventory; check `letters` |
| Methods of `RawSignatureTracker` and `AgentTracker` without a window not listed | the walk went only down from owned functions | every function without a window that uses an owned one or stands within three places of one has a row |
| One method set under four owners | the caller or the place decided | [shapes.py](shapes.py) reads the maps and offsets of the receiver (R4) |
| `QuorumStatus` not mentioned | the type table gives it to abci | T3 of the rules: held by `UniqueKeyState` only. 63 readers and writers of its names `Q` and `N`, probable |
| 112 functions owned because registered | rule `owner-on-main` | removed; on-hold.tsv |

[differences.tsv](differences.tsv) lists the 138 functions that are owned here and not by a strong or probable row of `effects.tsv`, with the evidence. The reverse does not occur.

## On hold and undecided

A gate can not be judged before these have an owner. The binary shows none so far.

- 16 functions of one shape, probably `abi_decode` (`0x38d3310..0x38d7ba0`, 19,332 B): they stand between two functions of l1/src/utils.rs, and only the caller names `utils::abi_decode`. Place and callers are leads.
- Decimal helpers `0x421e9d0`, `0x43099f0`, `0x46aa250`, `0x274b760`, `0x57c70c0`; address predicates `0x421a3c0`, `0x421a520`, `0x421a680`; transaction hash `0x421dc00`.
- Initialisers of the address sets that chain_ext.rs reads: `0x46e7ec0`, `0x46e7ff0`, `0x46e83c0`, `0x46e87c0`, `0x46e8b90`.
- Steps that only owned functions call: `0x14cf1d0`, `0x430a340`, `0x5429c60`, `0x5436860`, `0x38bcaa0`, `0x38bcb80`, `0x38bddf0`, `0x5a0b300`, `0x5a0b6e0`, `0x527b340`, `0x5290fd0`, `0x52ccbf0`.
- The others are named with their lead in on-hold.tsv.
- Not registered here: 12 BOLE lending steps and 5 more lending steps, functions that use an owned one, and neighbours.

## Owner moves

[moves.tsv](moves.tsv) lists every change that strong or probable evidence asks for. `now` (9) may be moved from here. `peer` (35) touches action-wire, bridge, fees or
transport and waits for a yes of the session that works on them. `agreed` (9) has that yes, and that session moves the rows itself ([peer-yes.tsv](peer-yes.tsv)).
`waits` (63) are bodies of `QuorumStatus`: rule T3 gives the type to l1-shared (probable), but the type table on main still says abci, so they stay where they are
until that table is corrected. They are counted in the list above. This includes the two 508-byte action-wire readers
at `0x3669cd0` and `0x535b1f0`. Their calls to `0x3140e50` and `0x4bdbcc0` lead to the Q/N readers listed in
[decisions.tsv](decisions.tsv). The publication hold applies even when another component owns the window.

[moved.tsv](moved.tsv) lists the 286 windows (573,411 B) whose owner this packet has changed in the registry, with the old owner, rule and evidence. Nine windows held in
the registry index itself are still under `now`; only the owner of the index can edit them. [l1_shared_moves.py](l1_shared_moves.py) gives older packets the owners from before.

## The other parts of the identity bar

[measure.py](measure.py) finds every branch and every rip-relative operand of the 923 functions again.

| Part | Count | Open |
| --- | ---: | --- |
| Unwind records ([unwind.tsv](unwind.tsv)) | 923 | 16 without a verdict (13 of them have no window); the other 907 are equal |
| `.rodata` addresses ([data.tsv](data.tsv)) | 853 | 13 outside every data window |
| `.data.rel.ro` addresses | 315 | 8 |
| `.data` addresses | 11 | 0 |
| Functions called or jumped to ([calls.tsv](calls.tsv)) | 3,065 | 10 without a window; `0x451d1c0` is the only one without an owner |
| Functions only taken by address | 7 | 0 |
| Data operands ([operands.tsv](operands.tsv)) | 692 functions | 294 fields differ, 16 are placeholders, 5,517 are not recorded |
| Calls and jumps through a register or a table | 835 | no static target; not resolved |

Operands come from [RE-001-node115-five-operand-audit](../RE-001-node115-five-operand-audit/README.md). It saw all but 91 of the functions with an open operand; for
those every data operand counts as not recorded. A field counts as open until a record shows what the compiled object held.

## How a function is decided

[scan.py](scan.py) and [features.py](features.py) decode all 135,313 functions once and do not read the registry. [l1_shared_inventory.py](l1_shared_inventory.py) then asks in this order:

1. [decisions.tsv](decisions.tsv): decisions made by reading, with rule, strength and conditions that the script tests in the binary.
2. Derive text that names a type of [spec.py](spec.py); the whole key set of such a type; a Location in one of its eight files; its type name.
3. Registered under l1-shared and none of these: undecided, on hold.
4. Reached only from owned functions: keeps the owner it has. Without a window: undecided.
5. No window, and uses an owned function or stands within three places of one: the owner that its own type or Locations name, else undecided.

Conditions in decisions.tsv: `maps-of:W` two maps of argument 0 at +0 and +0x20 with the row sizes that the `ValueState` writer W walks. `map:N@X/S` a map of argument N at offset X with rows of S
bytes. `at:N:X,..` offsets read from argument N. `hands-on:N+X` the address X in argument N goes to a callee. `gives:F:K=N` argument N becomes argument K of F.
`result-of:F` every caller passes the result of F. `called-by:F,G` at least one of these calls it. `only-through:F` every way up passes F. `letters` exactly these keys of one letter. `code` an instruction. The rest names types, texts, callers and callees.

## Observed, inferred, open

- Observed: extents (equal to the window length for all 910 owned functions with a window), call edges, texts, Locations, keys, offsets, and the verdicts of the committed comparisons.
- Inferred: ownership. The types of `spec.HELD` belong here because #115 holds them only inside types of l1-shared (one sign, so probable).
- Not searched: clone, comparison and other derived code of these types that holds no text, key or Location; code reached only through a register.
- Owner, compare state and data windows are those of main on 2026-12-25.

## Reproduce

Python 3.12 with capstone. The first run decodes the binary (about three minutes) into `work/l1-shared-binary-inventory/`. `--write` makes the list again from the registry as it is; `--live` names what changed since.

```
D=research/work-items/RE-001-node115-l1-shared-binary-inventory
python3 $D/l1_shared_inventory.py --write && python3 $D/measure.py --write
python3 $D/l1_shared_inventory.py --check && python3 $D/measure.py --check
python3 tools/run_tests.py --only tests/test_l1_shared_binary_inventory_115.py
```

[offline.log](offline.log) is the output of the two checks. They compare the extents with a second reader and the operands with a second decode, decide every function again and run the corruption controls.
