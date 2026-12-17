# RE-012 #3927 mode-2 catch-up peer queue

Component node-runtime, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 11ce31103f780a177922a4c1ace3d490703407bf. Independent MIT Rust.

## Reproduce

From repository root run the following offline. tests.log retains versions,
source hashes and filtered test output. trace.log freezes target bytes and
fixture rows (length, u64 draws, then little-endian IPv4 and cumulative draws).

    p=research/work-items/RE-012-node115-nonvalidator-mode2-startup-route
    python3 -B "$p/checkpoint-handoff/trace.py" | diff - "$p/checkpoint-handoff/trace.log"
    bash "$p/catchup-queue/replay.sh"

## Evidence and implementation

Previously select_checkpoint stopped at the snapshot (before.log). Now
CheckpointHandoff::catch_up_peers in src/hl-node/src/cli.rs starts the
stale/missing child. Fresh bypasses it. The override integration test
retains even the failed status IP. See checkpoint-handoff for parent edges.
All coordinates below are ELF VAs in hex. trace.log gives FDE/file ranges,
body hashes and selected decoded bytes.

2ad718c retains config+10, loads chain from +42 and passes the IPv4
span to 2360050. The copied vector becomes a deque with head zero.
2ad7793 calls 2cad810. Its descending inclusive index sampler 2933eb0
uses BSR and a masked shift to get (span << leading_zeros) - 1, retrying
when the unsigned low product exceeds this zone and returning the high
product. This supports sharing the live selector's shuffle in
src/node-runtime/src/peer_sync/candidates.rs via peer_sync.rs.
The swaps wrap at capacity and operate on four-byte words. 2ad7ac4
advances the head modulo capacity and decrements length, then reads the
old head into +50. 2ad7c98 forwards chain and IP. Retry edges at
2adbcbd, 2adbcca and 2adbd09 return to the shuffle.
Empty goes via 2ad7a5e to 2ad7770, which resets the head and appends
the retained roots via 2486360. Tests assume no intervening additions.

## Results and limitations

trace.py uses the repository integer instruction interpreter on the shuffle,
buffered sampler and pop blocks, supplying words at the RNG buffer and
materializing copies/refills from the observed spans. No captured execution.
72 synthetic sequences of lengths 1 through 8, both checkpoint arms,
one full drain plus first refill select give 792 checks per debug build.
Each of four single-byte corruptions (pop scale, loop bound, swap scale,
head store) changes 54/54 sequences of length at least three.
No RNG generation, discovery, retry scheduling, allocation or logging model.
An invalid empty snapshot yields None instead of spinning. No machine-code
comparison, masks, registration or gate. Next bind the greeting input at
2ad7c98 to the connector.
