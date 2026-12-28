# RE-012 #3927 | Freeze writer return layout

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7737b783735b2a3559bbf3a2eac8ccc1a8b31de8`. Static offline work only.

Does the [cleanup probe](../RE-012-i3927-freeze-cleanups/) return the same
value that the replay worker consumes? Its Rust tuple put a byte at +24 and
a word at +32. The node writes them in the other order. [outcome.patch](outcome.patch)
replaces that tuple in a temporary copy with a named pair and checks the
nested field offsets at compile time. The historical comparison is preserved.

## Observed path

The writer at 0x4fcb590 saves the replies from the 256-byte apply result.
It reads the exchange at lock +0xb00, then height at exchange +0x28.
When a schedule is present, 0x4fcb896 compares the first height to the
first schedule. At 0x4fcb89c the writer reloads the exchange pointer.
A present schedule on that read branches to 0x4fcbcd1 if it falls below
the reloaded height. With no first schedule there is no reload.

| Return offset | Source or operation | Consumer in 0x5a6e1e0 |
| ---: | --- | --- |
| 0–23 | Apply result +24, vector header | rsp+0x180 |
| 24–31 | First height, store at 0x4fcb92a | rsp+0x120, archive height |
| 32 | First equality or false, store at 0x4fcb926 | rsp+0x5c, wait decision at 0x5a6e4e4 |
| 40–63 | Version, height, EVM block number on the status path | rsp+0x550 |
| 64–75 | Twelve time bytes | rsp+0x568 |
| 76 | Status equality or false | rsp+0x574 in the timing copy |

Field names follow the [status trace](../RE-012-i3927-115-4fcb590/).
No meaning is assigned to padding. The comparison follows all 80 bytes
through both intermediate copies and the last five vector moves. Before
copying back it overwrites the old slot with a different marker. A test
redirecting a store at compiler offset 0x558 initially escaped the value
check because the old bytes were still present. With the marker the
comparison rejects that control.

## Results and limits

[verify.py](verify.py) uses the existing offline instruction evaluator and
[worker](../RE-012-node115-gossip-replay-worker/replay.py). It compares
five ranges of the pinned FDE, the previous object and [the new object
record](writer.json). The previous and corrected bodies differ only in
seven bytes starting at +0x3c1. The writer is still 2,250 bytes against
2,248 with different CFA and LSDA. The new build reproduces all 13
cleanup comparisons including 2,276 placed bytes and their unwind records.
No coverage or identity gate advances.

[cases.jsonl](cases.jsonl) records the first and second height/schedule
pairs, padding marker, result hex and worker trace. The 168 rows include
two markers, zero and maximum heights, equality, absent schedules and
unsigned order checks. The stale second schedule reaches the assertion
edge 20 times. The remaining 148 results agree byte for byte. All 148
old returns have the swapped pair. Feeding the corrected returns through
the worker gives 40 waits. Both flags are true 24 times, only the first
16 times, only the second 36 times and neither 72 times. Hash selection
and archive height follow the first height. Timing receives all 40 bytes
of the suffix and a separate argument of one.

The pointer substitution at the reload is a diagnostic distinction
between loads. It does not establish that the exchange changes while
locked. The report cell is ready. The object reads a synthetic ready word
at its unplaced PC32 address. The five ranges skip the operation itself,
cleanup, lock and timing calls, and stop at the assertion branch on failure.
Worker calls use the existing hooks with an empty response vector. A
separate test moves three distinct header words. No captured code ran.
Whole-body placement, helper effects and runtime behavior remain open.

## Evidence

Change types: non-ui

[Offline results](offline.log). Rebuild with the repository's locked
Rust 1.95.0 dependencies, Capstone and GNU patch. From the repository root

```sh
p=research/work-items/RE-012-i3927-freeze-writer-layout
python3 -B "$p/verify.py" --rebuild
python3 -B tools/run_tests.py --only test_node_runtime_freeze_writer_layout_115.py test_node_runtime_freeze_cleanups_115.py test_node_runtime_replay_response_lifetime_115.py test_node_runtime_freeze_return_115.py test_node_runtime_profiled_locks_wave34_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Omit `--rebuild` for replay from the saved records. Use `--write` to
regenerate the compiler record and cases. Tests also reverse the pause
comparison, change the unsigned assertion boundary and redirect a store
in each of the three return copies.
