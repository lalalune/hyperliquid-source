# RE-009 #11358 · Which callers select a checkpoint by height?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `62701879d07a6c743cd0538ec0da4eb49dbec58e`. Addresses are linked ELF VAs.

Do the marker scans establish whether a missing payload at the highest completed height
prevents restoring an older row? **That policy remains unresolved.** The distinction
matters for the local `DbHome::load_latest_checkpoint_with_payload_file` adapter.
A marker scan that returns several rows can feed a variety of selection policies.
For the two local state readers below, the file read precedes the checkpoint lookup.

## Caller evidence

The [offline trace](offline.log) checks all eight direct calls found in `.text` to
the three scanner starts. Each scanner calls the numeric provider with zero suffix
length and tests the global marker and selector-2 fallback through the same regular-file
predicate. The [home selection](../RE-009-node115-checkpoint-home-selection/README.md)
and [scan error](../RE-009-node115-checkpoint-scan-errors/README.md) packets establish
the predicates and the vector layout. The standalone scan at `0x4468e30` stores the
height at row +24, increments the count at `0x44690f4` and returns the vector at
`0x4469481..0x4469495`. Its five direct consumers separate into three maintenance
paths and two exact-height searches.

| Direct call | Scanner | Distinguishing observation |
| --- | --- | --- |
| `0x38c42bb` | `0x4468e30` | Dispatcher `0x4d98cab` reaches this caller through slot `0x64e9540`. The caller references `/data/daily_evm_checkpoints/`. |
| `0x38c5217` | `0x4468e30` | Dispatcher `0x4d98d59` supplies 100 through the count route. The caller reaches `0x3d5dab0`. |
| `0x38c5908` | `0x4468e30` | Dispatcher `0x4d98e7d` reaches this caller through `0x64e9550`. The caller reaches filter `0x3d5dca0`. |
| `0x3915d6d` | `0x4468e30` | Saved RDX in RBP is compared to row +24 at `0x3915df7`. |
| `0x4468c51` | `0x4468e30` | Saved RDX in R12 is compared to the last row word at `0x4468cca`. |
| `0x2add106` | `0x25d3f20` | Reader result R14 supplies the height at `0x2add0e5`. |
| `0x2cc15de` | `0x25d3f20` | Reader result R15 supplies the height at `0x2cc15ba`. |
| `0x5646a27` | `0x59ffa30` | `0x5646a06` compares the requested value with state +40 before the call. |

Both inline selectors save RDX at stack +232. Their loops compare the saved argument
against the last word of each 32-byte row at `0x25d49cf` and `0x5a004df`.
Equality is required to reach the candidate checks. See the
[restore row sources](../RE-009-node115-restore-mode1-row-source/README.md),
[exact comparisons](../RE-017-restore-checkpoint-exact-match-115/README.md) and
[maintenance dispatcher](../RE-009-node115-abci-maintenance-identity/README.md)
for the earlier path-specific work. The role names in the table are interpretations.

## Two reads of local ABCI state

The two calls into `0x25d3f20` use **different** relocated key descriptors.
At `0x2adcea7` the descriptor `0x64479d0` points at `0x605925`. At
`0x2cc1205` the descriptor `0x644dae0` points at `0x60eb53`. Both supply
the same ten bytes `abci_state` to `0x2c7d5f0`, whose equal-key branch
selects the three bytes `rmp`. Each caller tests that path, passes the same pointer
and length to `0x26a3610` and supplies a separate location descriptor resolving
to `node/src/local_abci_state.rs` line 32, column 30. The location describes the
call site. The reader calls decoder `0x1b44f30` at `0x26a38aa`.

On normal low-bit-zero returns, the callers load the word at returned pointer +40
and pass it in RDX to the exact-height scan. This connects the
[local state read](../RE-017-local-state-restore-115/README.md) to the complete direct
caller set. A missing file and an odd reader status bypass these success edges.
The [runtime fixture](../RE-017-node115-runtime-checkpoint-payload/README.md) uses
an independently authored `checkpoint.bin` format and fallback policy. Neither
that format nor any literal filename for the fully rendered state path is inferred here.

## Replay and limits

Run from the repository root using Python 3 and Capstone.

```sh
python3 -B research/work-items/RE-009-i11358-checkpoint-scan-callers/verify.py
python3 -B research/work-items/RE-009-i11358-checkpoint-scan-callers/test_consumers.py
```

The verifier checks the target digest, decodes 14 complete FDEs, searches every
`.text` byte for E8 or E9 rel32 transfers to the three entries, and requires every
candidate to be a decoded E8 call in its expected FDE. No `R_X86_64_RELATIVE`
addend in `.rela.dyn` names these entries. Controls remove individual callers,
redirect slots, change key and location bytes, and mutate call displacements,
equality branches, marker selectors and height offsets in memory. No captured code runs.

This comparison assumes ordinary helper returns and stable path bytes. It does
not cover arbitrary indirect dispatch, other compiler copies, later fallback behavior,
native restart compatibility or RocksDB integrity. There is no registration or gate change.
