# RE-001-node115-five-record-names: 157 windows compiled with the record and field names of #115

- Components: `l1-shared` (#3914), `staking` (#3928), `vaults` (#3925), `assets` (#3908). Part of each; none is finished by this.
- Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. It is read as data and never run.
- No gate is requested or changed. Component and dependency tag of every row stay as they were.

## Question

[RE-001-node115-five-operand-audit](../RE-001-node115-five-operand-audit/README.md) lists operands whose compiled content is another text than
#115 holds, or a stand-in. RE-001-node115-five-expecting-texts and RE-001-node115-five-json-field-keys repaired 91 of them; 406 were left, in
157 windows. How do they stand now, and do the harnesses give the windows of #115 when they are compiled with the names of #115?

## How the 406 fields stood before this packet

Measured on commit dbf2313cb3f555f3298afdd5f6eed6e0b09c4b9e, per field, with the body of the registered row ([before.tsv](before.tsv)):

| | l1-shared | staking | vaults | assets | all |
| --- | ---: | ---: | ---: | ---: | ---: |
| rebuilt with the right content | 0 | 0 | 0 | 0 | 0 |
| only filled: the 4 bytes were read from #115, the compiled content was still wrong | 276 | 45 | 18 | 0 | 339 |
| not filled: the row still had a relocation there | 18 | 45 | 0 | 4 | 67 |

300 of the 339 were filled after the audit, by the "relocation-fields" packets (l1-shared 258, staking 27, vaults 15); 39 had been filled before it.
315 of the 339 are in rows that were raw-equal; 24 are in rows with other open relocations. A row with filled operands counts by a decision of the
project owner, but the source behind it named another type.

## Result

All 406 fields are now compiled with the content of #115. The 157 windows are complete functions, 365,448 bytes, equal to #115.

| name in #115 | was | component | fields | windows |
| --- | --- | --- | ---: | ---: |
| `struct RawSignatureTracker with 3 elements` | VoteTrackerInner | l1-shared | 255 | 69 |
| `struct UniqueKeyState with 2 elements` | S2 | l1-shared | 24 | 12 |
| `struct Range with 2 elements` | S2 | l1-shared | 6 | 3 |
| `struct ValidatorHardPolicy with 2 elements` | S2 | l1-shared | 6 | 3 |
| `struct MultiSigTracker with 1 element` | S1 | l1-shared | 3 | 3 |
| `struct EpochValues`, `ValidatorState`, `TotalWithdrawal`, `Vote` with 2 elements | S2 | staking | 28 | 14 |
| `struct EpochDelegation with 3 elements` | S3 | staking | 9 | 3 |
| `struct variant StakingLink::TradingUser`, `::StakingUser` with 1 element | Requested, Linked, Staker | staking | 16 | 16 |
| `struct ActionTracker with 4 elements` | EpochVote | staking | 12 | 3 |
| `struct Delegation with 2 elements` | LockedWei | staking | 6 | 3 |
| `struct CWithdrawal with 2 elements` | Withdrawal | staking | 6 | 3 |
| `delegations`, `jailed_signers`, `pending_withdrawals`, `distribute_reward_bucket_guard` | synthetic keys | staking | 12 | 12 |
| `native_token_reserve` | a synthetic key | staking | 1 | 1 |
| `struct Ownership`, `ParentVaultState` with 2 elements | S2 | vaults | 12 | 6 |
| `VaultRelationship` | PortfolioLinkStatus | vaults | 3 | 1 |
| `relationship` | a synthetic key | vaults | 3 | 3 |
| `tuple struct UsdcNtlScaleSerde with 2 elements` | S2 | assets | 4 | 2 |

**The names were read from #115**, at the operand of the window ([names.tsv](names.tsv) says so per name). That a record has this name, and that the
record with the layout of the harness compiles to this code, is shown. The name does not follow from the build.

## What is registered

25 rows now point at these bodies: 17 of `staking`, 7 of `vaults` and 1 of `abci`. The other 132 windows are proved here and **not registered**: on
2026-12-26 their rows stood under `l1-shared` (90) or `foundation/vendored-crates` (42), which other work owns ([waiting.tsv](waiting.tsv)). The tables
above count by the owner of 2026-12-25.

The rows keep the whole old row as `prior_candidate`. RE-001-node115-five-json-field-keys reported that it could not make the 201-byte form of
`delegations`, `relationship`, `jailed_signers`, `pending_withdrawals` and `distribute_reward_bucket_guard`; those 15 windows are among these. They come
out when the names replace the keys in the unchanged wave 20 harness.

## What is shown and what is not, per operand

| Operands of the 157 windows | |
| --- | ---: |
| data, compiled content equal to #115 (406 of them are the repaired ones) | 1,723 |
| panic `Location` or source path that differs from #115 in path or line only | 564 |
| call or address of a function, filled from #115 | 2,562 |
| entry of the PLT, filled from #115 | 143 |
| slot of the GOT, filled from #115 | 1,246 |

- Every destination was **read from #115**. For data the compiled content was then compared with what #115 holds there; `repair.py` refuses any
  other difference. The 564 Locations name a file or line of the harness or of the build machine and are **still wrong in the source**.
- Calls, PLT entries and GOT slots are only checked to be the start of a function, an entry or a slot. **Whether the compiled callee is the callee of
  #115 is not shown here.** Some of the compiled callees are known to have other bodies than those of #115, mostly panic helpers of the standard library.
- Records of the harnesses are stand-ins where they were before. The fields `a` and `b` of the four records added to the wave 20 harness, and
  every field name that no operand here shows, are names of ours.
- 157 windows rest on 47 compiled functions: #115 holds up to 18 copies of one function. That a copy belongs to its component is not claimed here.

## Files

- [harness.py](harness.py) stages the seven harnesses of the repository with the names of `names.tsv` and compiles them; it changes nothing in their packets.
  `keep.sh` stands in for the linker. `objects/`: the 21 objects that hold the functions and what they refer to.
- [fields.tsv](fields.tsv): the 406 fields. [windows.tsv](windows.tsv): which compiled function stands for which window.
- [waiting.tsv](waiting.tsv): the windows whose row was left as it is, with its owner.
- [comparison.json](comparison.json) and `placed.bin`: every operand with its compiled content, and the placed bodies.

## Reproduce

```sh
python3 -B research/work-items/RE-001-node115-five-record-names/harness.py work/names           # rustc 1.95.0, about 8 minutes; nothing is linked or run
python3 -B research/work-items/RE-001-node115-five-record-names/repair.py --pack work/names     # objects/ and windows.tsv
python3 -B research/work-items/RE-001-node115-five-record-names/repair.py --check               # needs no compiler
python3 -m unittest tests/test_five_record_names_115.py
```

[offline.log](offline.log) is the output of `--check`. Controls that must be refused: the old name of the harness and a run of `x` in each of the 406
fields, two flipped bytes per window outside the operands, and each window moved by 16 bytes.
