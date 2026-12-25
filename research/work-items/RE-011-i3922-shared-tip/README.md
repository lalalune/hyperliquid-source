# RE-011 · #3922 · The live height used by fee history and log scans

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is which height the two EVM RPC handlers use when the archive
and the state disagree, and whether suspension changes their choice.

## Observations

[interpret.py](interpret.py) checks the target hash, five FDE extents,
four direct calls and eleven instruction encodings. It then uses the
repository's offline x86 interpreter. The node file stays data.

| Poll FDE | Call | Wrapper FDE | Call to shared reader |
| --- | --- | --- | --- |
| fee history `0x2a1fd20..0x2a21c6d` | `0x2a1fed0` | `0x2a21c70..0x2a225bd` | `0x2a21d2d` |
| get logs `0x2a2cb70..0x2a2f0c7` | `0x2a2ce79` | `0x2a06710..0x2a07039` | `0x2a067c5` |

Both paths take the pointer at context `+0x3d8`. With its byte `+0x160`
clear, the wrappers pass the pointee plus 16 to
`0x2a3eb60..0x2a3f072`. Call this argument *state*. The successful
uncontended compare-exchange at `0x2a3ebc6` adds 16 to the word at
state `+0x6a8`. Two paths in this critical section load a pointer from
state `+0xb00` and read the height at the pointer plus `0x39d8`.

| State field `+0x128` | Height load | Release |
| --- | --- | --- |
| 1,000,000,000 | `0x2a3ec3d` | `0x2a3ec4b` |
| 0 with seconds 999 at `+0x120` | `0x2a3ed26` | `0x2a3ee16` |

The harness checks that the word is 16 at the read and zero on return.
The labels *state*, *height* and *reader* describe the observed uses.
The complete source types remain unknown.

## Behavior

The fixture has rows 0 through 15 and varies the live value independently.
For a live height of 12, `eth_feeHistory` with a count of two and any
of `latest`, `finalized`, `safe` or `earliest` requests rows 11 and 12.
`pending` reduces the capped count by one. An explicit `0xf` requests
14 and 15 and skips the state read. Zero count and invalid reward order
also skip the read. A tagged request at the maximum 64-bit height fails
before the range scan. At height 16 the missing archive row produces
error tag 9. The selectors use the existing
[number decoder](../../../src/node115-block-number-text/src/lib.rs) tags.

For `eth_getLogs`, an empty filter selects 12. An explicit range 14 to
15 still reads the live height and returns the two archived logs.
`earliest` as the lower bound selects zero. A range from 0 to `safe`
costs one unit, acquires one permit, reads 0–4, 5–9 and 10–12, then
releases the permit. Requests spanning five and six blocks distinguish
the permit boundary. The six-block request acquires the permit.

Each case runs with and without a suspension under both timing paths
using two fill bytes. On `Pending`, the harness changes the source
height by flipping bit 8 and polls the same frame again. The target
issues no second read. Ranges, results, charges and permit releases
agree across the four runs. The saved state bytes distinguish the waits.

| Suspension | Offsets in the outer frame | Bytes |
| --- | --- | --- |
| Fee history range join | `0x2f0`, `0x2e8`, `0x2e0` | 3, 3, 3 |
| Log scan permit | `0x790`, `0x581` | 3, 3 |
| Log archive range | `0x790`, `0x581` | 3, 4 |

The last two states agree with the independently [compiled scan
destructor](../RE-011-i3922-log-scan-drop). The 24 cases yield 23
suspensions in each suspended pass. Four negative controls redirect a
load to the adjacent word, exercising both paths from each poll. Two
others change the pending decrement and the log chunk end. All six
change the decoded result. Mutations exist only in interpreter memory.

## Implementation and reproduction

The offline backend accepts an optional `state_block_number`. Fixtures
without separate state retain the archive fallback. An explicit fee
selector bypasses the lookup. The [Rust test](../../../src/evm-rpc/tests/shared_tip_115.rs)
checks serialized fee history, selected log heights, charge units, errors
and the block number returned by the same backend. It also covers a
live value of zero. Running the test with the old archive-only lookup
selects oldest block 14 instead of 11 in the first case.

Run at the repository root with the node artifact installed.

```sh
d=research/work-items/RE-011-i3922-shared-tip
python3 -B "$d/interpret.py"
cargo +1.95.0 test --offline --locked -j1 --manifest-path src/evm-rpc/Cargo.toml --test shared_tip_115
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records the target replay and controls.
[vectors.jsonl](vectors.jsonl) stores each request, the archive and
state inputs, untimed read sites, pending states, ranges and results.
The replay compares this file byte for byte. `--write` regenerates it.
[tests.log](tests.log) records the positive test and
[negative.log](negative.log) the expected failure after replacing
`self.state_block_number` with `None` inside `latest_block_number` in
a private build. Build paths are shortened in the logs. The independent
Rust and Python work here is MIT. No upstream application source or
commit is known.

## Scope

The [fee harness](../RE-011-node115-fee-history-whole-future) supplies
its synthetic range data, task completion, allocation and error hooks.
The [log harness](../RE-011-i3922-get-logs-scan) supplies synthetic
rows, permits and store completions. Its previous height hook is removed.
The wrappers and shared reader are interpreted from #115. A deterministic
clock supplies timestamps. Two instruction forms are handled locally
at the four pinned sites for a single thread and valid nanoseconds.
The runs omit tracked wrappers, lock contention, errors from the shared
reader, live storage, scheduling and network transport. The synchronous
backend models the resulting choice of height. This is path evidence
for both polls. The complete poll code, all helper bodies and whole-node
equivalence remain open. No new compiler match or gate is claimed here.

The [full evm-rpc suite](suite.log) passed 134 tests with the same
patch and Rust toolchain, omitting the final `--test shared_tip_115`
argument. The private Boat build used the crate sources from
`f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c` with this patch and test.
The cached path dependencies were from
`bf0aa906413e5f939677e90712503e713629347f`. Cargo reported an
existing unused import in global-constants.
