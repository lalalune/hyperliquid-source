# RE-007 #3916 risk — filtered snapshot to tag-4 events

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at source base 654b677b4d2a4345ec24b36a7d295caf95371103.

## Reproduce

From repository root on Linux x86-64. Use fresh output paths. Versions
and input hashes are in results.txt. Only independent Rust runs natively.

```bash
set -eo pipefail
q=research/work-items/RE-007-node115-nested-key-iterator-source/filtered-events
bash "$q/replay.sh" work/join-a | diff - "$q/results.txt"
bash "$q/replay.sh" work/join-b | diff - "$q/results.txt"
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
```

## Evidence

Change types: non-ui

Proof of change: The previous dispatch-drain visitor hook replaced the
source map. The RE-006-twap-finish-115 precheck used a supplied result.
This replay follows actual static bytes across both boundaries. Rust
probe.rs uses the crate's dispatch and State::take_filtered together.
It projects the filtered tag-zero builder input and normal event fields.

ELF VA call chains in dispatch order, with each row followed through the
same searches, shifts and pruning as ../filtered-take where applicable.

| Dispatch | Visitor | Take | Filtered removal | Builder hook |
|---|---|---|---|---|
| 0x5a164d0 | 0x5a17dd0 | 0x5a10250 | 0x5a11b80 | 0x5181da0 |
| 0x5a16b10 | 0x5a18550 | 0x5a10560 | 0x5a11970 | 0x51821b0 |
| 0x5a17150 | 0x5a18190 | 0x5a10250 | 0x5a11b80 | 0x5181da0 |
| 0x5a17790 | 0x5a18840 | 0x5a10560 | 0x5a11970 | 0x51821b0 |

Runtime logs: results.txt records FDE boundaries, body hashes, actual
visitor and take hex, samples and SHA-256 over exact compared LF lines.
See ../dispatch-drain for caller bytes. The first 88 builder input bytes
are the removed value. Perpetual uses selection at +16 divided by 10000
with market stride 0x510. Spot forwards context+0x90. The synthetic
120-byte status depends on the first two body bytes. The event comparison
covers +0..136 and +152..192 (half-open), including the reason word
0x8000000000000001, order key, moment and address. Inactive reason bytes
and tail are excluded. A preceding event stays intact. Remaining group
and key order are compared after return through the empty pending queue.

Test results: Two optimized builds agreed. Each caller matched 128 cases
and 816 events using three groups, four sizes, two heads, four match
patterns and selection 0, 9999, 10000 or 39999. Four changes of event tag
4 to 5 diverged. Eight target-only controls with market count four,
selection 40000 or u64::MAX and one or five rows stopped at 0x64df6a0
with marker 0x156 and length 43. The first row was already removed,
its group pruned only for the singleton and no event appended.
Three crate tests passed.

## Limits

The status builders, temporary marker drop, memory primitives, allocation
endpoints and failure endpoint use hooks. The event vector has spare
capacity. Pending live hits, trees, event growth, panic and unwind are
outside this comparison. No compiled identity, registration or gate.
Next follow a queued hit through filtered absence into the live removal
helper and compare the tag-one builder handoff.
