# RE-012 #3927 · Does a live zero-weight row affect the first proposer?

Node runtime and gossip, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline and mutation runs used `9ef46a1f9477a46417d13601de05049fd5275e47`.
Rechecked on `09f778bce6b7e57b0bdb84c9357b4d19c3d902b2` with the test
in `src/hl-node/tests/gossip_batch.rs`. Main already implements this path
in `BatchSchedule`. Its full-ring test leaves only one eligible key.

## Evidence

[Selected ELF VA instructions and relocations](static.log) show the first
lookup at 0x595cb67 must return 0x2e to reach 0x595cbb5. On success the
ring arm at 0x595cc5f reads length and head. With capacity 4, head 2 and
length 3, the subtraction at 0x595cc81 leaves 1. The branch at 0x595cc84
takes the two-slice path. The 5-bit shifts yield byte ranges [64,128) and
[0,32) relative to the buffer. Collector 0x5b7fca0 calls 0x543ec80,
which switches slices on exhaustion, steps 32 bytes and reads weight at +24.
Key equality against jailed entries loops at 0x543edc9.

The zero branch at 0x595d8d5 goes through the index increment at 0x595d779.
Thus a retained zero occupies a position without emitting an event. Using
the [selection proof](../../../RE-008-proposer-selection-115/PROOF.md)
for ordered rebuild, tripling, event sorting and round indexing, the first
event of positive non-member i is approximately i/(3 × weight × row count).
The first events are well separated in these fixtures.

| Logical rows after jail filtering | Earliest coordinates | Round 0 |
| --- | --- | --- |
| zero, A, B | A 1/9, B 2/27 | B |
| A, B | A 0, B 1/18 | A |
| zero, A, B, spare | A 1/12, B 2/36, spare 3/108 | spare |

## Reproduce

From the repository root after `make index fde-index`, use the four
start/end pairs in static.log as lo and hi. FDEs guide decoding only.

```sh
bin=artifacts/node/115/hl-node
sha256sum "$bin" src/hl-node/{Cargo.lock,src/gossip.rs,tests/gossip_batch.rs}
readelf -rW "$bin" | grep -E '064e(8738|64b0|86f0) '
objdump -d -Mintel -w --start-address="$lo" --stop-address="$hi" "$bin"
CARGO_TARGET_DIR="$PWD/work/ring3927/target" cargo +stable test --locked --offline --manifest-path src/hl-node/Cargo.toml --test gossip_batch -- batch_schedule_ --test-threads=1 --nocapture
```

[Before](before.log) and [after](after.log) retain test output with build
noise, thread IDs and trailing whitespace removed. Run the command on each
test revision with unchanged gossip.rs, then independently replace
`.take(*len)` in that file with `.take(rows.len())` (capacity) or
`.take(*len).filter(|row| row.weight != 0)` (zero). Restore after each run.
Both mutations passed the old test and failed the new one with keys 4 and
2 respectively instead of 3. Both tests passed with production code restored.

Offline Rust only. No captured execution, networking, byte comparison,
normalization masks or gate change. Native malformed inputs remain outside
the model. The existing safe rejection is unchanged. Next trace whether
zero-weight entries survive production stake snapshot construction.
