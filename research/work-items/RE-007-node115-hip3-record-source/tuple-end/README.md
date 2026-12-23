# RE-010 #3920 HIP-3 direct tuple completion

dex-registry, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ae6efdf92a525c6f94b30f96c06e1a19517725d5. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The callback previously could not reject a write.
src/node115-hip3-disabled-record now exposes try_write_sub_deployers
with separate input and sink errors. Both APIs emit logical headers and
strings individually, splitting the previous grouped label and star key.
Callers should concatenate successful chunks and discard partial output.

The loop loads the sentinel 1<<63 into RBP and computes R14 = RBP+4
at 0x2255b7b. At 0x2255c5b serializer +12 == 2 takes a different pair
setup. Both successful array(2) calls store RBP at stack +64 before
the key. The value helper's negation overflows at 0x2296e97, bypassing
buffer writes and calling 0x223a820 with the serializer. The tuple
therefore still has the sentinel at 0x2255d8c. Its finalizer jumps
from 0x229981d to the epilogue with success and no trailer.

Header errors branch separately at 0x2255cae and 0x2255d29. Failed
key and value results bypass finalization at 0x2255d69 and 0x2255d80.
The common return at 0x2255e78 forwards three words. The Rust sink
models short circuiting and opaque error preservation at logical item
boundaries. The original error ABI, partial string writes, allocator,
buffered sequences and unwind behavior remain outside this API.

## Reproduce

Test results: From root run
`bash research/work-items/RE-007-node115-hip3-record-source/tuple-end/replay.sh`.
Rust 1.95.0, Python 3.12.3, Capstone 5.0.7. Two identical locked release
builds, 15 tests, Clippy and formatting passed. Replayed all eight prior
sibling replay.sh scripts with bash and parent verify.py with python3 -B
before refreshing the two live source pins. No captured execution.

Runtime logs: [Offline output](offline.log) includes five full FDEs.
All 23 target-derived key encodings from sub-deployer-keys across two
storage forms and two labeling modes passed 92 successes and 938 sink
failures at successive item boundaries. The test also checks no later
lookup after key failure. The existing RE-002 linked tuple body matches
477/489 before placing four rel32 calls and 489/489 after. Ten one-bit
changes break equality. No further masks. Destinations are target
bindings, with helper identity open. The earlier 504-byte DEX harness
candidate remains unmatched. No compiled identity claim for the API,
new registration or gate. Next trace the buffered pair and sequence end.
