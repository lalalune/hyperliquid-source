# RE-008: PendingWithdrawals and ActionTracker readers are reached only from staking state readers

- Component ID: staking (#3928)
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Addresses are ELF virtual addresses. The binary is read as data and never run.
- Claim status: struct texts, field names and direct call edges are observations; the owner is an inference from them.
- Scope: owner of 13 functions, 3 in-place owner moves and 1 label fix in the registry. Ids, extents, sources,
  evidence and relocations are unchanged. No new byte credit, no gate.

## Observations

[graph.tsv](graph.tsv) lists, for 35 functions, the exact set of functions that call each one directly (`call`/`jmp`
rel32 or a GOT slot, image115 of RE-008-i3928-staking-residual-ownership-115), and 9 roots. Each root loads the
struct text named in the table, and RE-001 `owners.tsv.gz` proves it `component:staking` by `own-type`:

| Roots | Struct text |
| --- | --- |
| `0x19123b0` `0x31db850` `0x49e3700` (MessagePack) `0x1e91e20` `0x4004910` (JSON) | `struct CStaking with 26 elements` |
| `0x1b8fc60` `0x30bf1b0` `0x4985220` | `struct ValidatorL1VoteTracker with 4 elements` |
| `0x4bcfb20` | `struct CValidatorProfile with 6 elements` |

Every upward path from each function of [settled.tsv](settled.tsv) stays inside graph.tsv and ends at these roots:

| Functions | Type (struct text it loads) | Owners table before |
| --- | --- | --- |
| 5 readers `0x1b9b820` `0x334ed60` `0x4936050` (MessagePack), `0x1ea05e0` `0x404eaa0` (JSON) | PendingWithdrawals | bridge lead, type-unsettled |
| 3 visit_seq `0x18639e0` `0x2fead60` `0x4837b60` | PendingWithdrawals | bridge lead |
| 3 any_inner `0x1c23560` `0x32379c0` `0x4982ab0`, visit_seq `0x2fc8920` | ActionTracker | action-wire lead |
| `0x53d4ab0` (17 B forwarder copy) | Decibps | serialization claim |

[readers.tsv](readers.tsv) checks the five PendingWithdrawals readers directly: each has exactly two direct callers,
a CStaking map visitor that loads the field name `pending_withdrawals` and a 126 or 153 B SeqAccess thunk whose
only direct caller loads `struct CStaking with 26 elements`. The five readers are therefore the
`CStaking.pending_withdrawals` field readers of the five CStaking deserializers. No other function in `.text`
loads `struct PendingWithdrawals with 2 elements` (a scan of every RIP-relative `lea` found these 5 only; the scan
is not part of verify.py).

## Registry changes ([move.py](move.py))

| Window | Before | After |
| --- | --- | --- |
| `elf-rmp-action-readers-1b9b820`, `elf-rmp-action-readers-4936050` (7,551 B each) | foundation, "MessagePack action reader family" | staking, "PendingWithdrawals MessagePack any_inner reader for CStaking.pending_withdrawals" |
| `node115-p07-json2-404eaa0` (5,385 B) | foundation | staking with `dependency: vendored-crates`, the tag its JSON twin `0x1ea05e0` already has |
| `node115-alt-decode7-2fc8920` (832 B) | label "EpochVote ... visit_seq" | label names ActionTracker, the struct text the node body loads; the harness body was compiled as EpochVote visit_seq with that text as a relocation |

## Inference and open items

The readers are serde code of staking state types reached only from staking state readers, so staking owns them
(the rule the action-wire lead set in RE-008-i3928-staking-owner-corrections-115). The verifier also reports graph nodes outside staking.

The [L1Map visitor comparison](../RE-001-node115-l1map-rmp-visitors-vote-actions/README.md) registered
`0x597a430` and `0x59a2590` under foundation after the initial replay. In the #115 caller
`0x4bff3f0`, the calls at `0x4bff525` and `0x4bff5d3` reach those two FDEs respectively.
Their sizes remain 1,309 and 1,055 bytes. The compiled visitors match 1,231 and 998 bytes
before masking, and all 1,217 and 987 bytes outside the recorded relocation fields.
Each has one measured callee of a different compiled size, so the concrete value types
remain uncertain. These registrations leave the caller graph and staking ownership unchanged.

Two graph nodes remain unregistered, the CStaking visitors `0x3ef45b0` and `0x48045b0`.
The foundation registrations, including the L1Map visitors and MessagePack `any_inner` frames,
remain with foundation for owner review.

## Reproduce

```sh
python3 -B research/work-items/RE-008-i3928-staking-type-owner-chains-115/verify.py
python3 tools/run_tests.py --only tests/test_staking_type_owner_chains_115.py
```

Raw output is in [offline.log](offline.log). Negative controls must be rejected: a foreign visitor, a reader start
replaced by a non-reader, a foreign thunk caller, a missing edge, a missing root and an added foreign caller.
