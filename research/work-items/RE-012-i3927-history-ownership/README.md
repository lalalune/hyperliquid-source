# RE-012 #3927 | Which history snapshot is released on duplicate rounds?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [execution worker](../RE-012-node115-gossip-nv-execution/README.md)
identified a discarded copy on the occupied path. The Rust history merge
in `src/node-runtime/src/peer_sync/execution.rs` previously skipped this
operation. Final history contents alone cannot detect the omission.
This change restores the copy and its immediate release and adds an ordered
comparison in `peer_sync/execution/ownership.rs`.

## Observations

[verify.py](verify.py) checks both FDE ranges and code hashes against the
[worker records](../RE-012-node115-gossip-nv-execution/records.json).
It reuses that packet's instruction interpreter and synthetic inputs.
The following direct call sites run with the history lock held.
[Site counts](sites.json) separate compact histories from depth-one trees.

| History and FDE | Vacant copy | Occupied copy | Temporary release | Eviction |
| --- | --- | --- | --- | --- |
| Jailed, 0x5acfd40 (969 bytes) | 0x5acfebf | 0x5acfe48 | 0x5acff46 | 0x5ad00a6 |
| Stakes, 0x5ad0110 (1,302 bytes) | 0x5ad02bb then 0x5ad03a2 | 0x5ad0329 then 0x5ad0534 | 0x5ad01db | 0x5ad057c |

The set and map clone models at 0x521b4d0 and 0x582e850 record their source
tokens. For an occupied copy the model sets bit 32 in the returned synthetic
handles. This distinguishes the temporary from the stored original with
the same token. For a one-element set, the first and last leaf handles
in the cursor passed to 0x51dc470 must agree. For a stake snapshot,
the map and set handles at +8 and +32 passed to 0x5b24e80 must belong
to the same snapshot. Only the temporary release sites receive tagged
handles. Live histories must still match the earlier replay exactly.

Each history produced 280 vacant copies, 118 occupied copies followed by
118 releases, and 319 evictions across 41 schedules. Each line of
[events.jsonl](events.jsonl) corresponds to the same line of
[cases.jsonl](../RE-012-node115-gossip-nv-execution/cases.jsonl).
Positive tokens denote copies and negative tokens denote releases. The two
stake fields count as one snapshot. The Rust test observes Clone and Drop
on the generic merge inputs and excludes disposal of the channel messages.

The 132 separate tree probes start with 32 even keys from 0 to 62.
Each history receives keys 0 through 64 and u64::MAX in independent runs.
All 32 occupied paths release the copy of the old value. Each of the 34
vacant paths releases the first eviction. The interpreter stops at the
conversion boundary with 31 keys and the last detached row still pending.

## Limits

This is static interpretation. The nested helpers use synthetic nonempty
values. The test covers the order of calls at those boundaries. Allocation,
full destruction, representation conversions, unwinding and contention
remain outside it. Rust retains BTreeMap storage and the first value for
each round. No captured executable ran.

An exploratory separately compiled model with different inlining choices
reached the jailed function's size but differed at 600 bytes outside
the 16 four-byte relocation fields. The stakes model was 100 bytes short.
The diagnostic in the log excludes those fields only within each common
prefix. Neither result qualifies for a window. Both helper identities,
their callees and the component identity gate remain open.

## Evidence

Change types: non-ui

Test results: [Offline log](offline.log) gives the tested base, file hashes,
environment, commands and results. The focused Rust suite passed 34 tests.
The four Python tests in `tests/test_node_runtime_history_ownership_115.py`
include marker loss, delayed release and eviction of a temporary.

Proof of change: Run the filtered Rust test in the log with the previous
merge body and again with this change. Schedule 3 previously recorded
`[9,5]`. The corrected sequence is `[9,9,-9,5,5,-5]` and all 41 sequences
match the target replay.

Runtime logs: [Redacted offline output](offline.log). From the repository
root run `python3 -B research/work-items/RE-012-i3927-history-ownership/verify.py`
to check both recorded files without regenerating them.
