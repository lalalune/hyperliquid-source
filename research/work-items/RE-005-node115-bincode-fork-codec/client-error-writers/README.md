# RE-005 | Both client error writer tables

Serialization fork, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base bef9d48cef0e6a54ce38c1ddc265d73367d1841e.

## Evidence

Change types: non-ui
Proof of change: src/bincode-fork/src/enc.rs now accepts borrowed
ClientBlocksErrorWire through GossipResponseRef::ClientBlocksError.
Previously only the status response was writable through that enum.
Test results: 67 tests per profile including tests/client_error_writers.rs,
14/14 dispatch entries resolved, 110596 frames and 2433112 counter states
matched. Flipping the expected tag low bit detected a mismatch.
Runtime logs: check.log from static ELF reads and offline Rust tests.

## Replay

Run at the repository root with the pinned ELF and offline Cargo cache

    bash research/work-items/RE-005-node115-bincode-fork-codec/client-error-writers/check.sh

Logs include versions, input hashes and six full ELF VA FDE disassemblies.
The vector writer loads response zero and Result one at 5aaa892 and
5aaa8b9, using 5821f30. Size uses 58220e0 at 5aaaccf and 5aaacf6.
Each checks success eight before dispatch through offset 10 hex.

diff.rs reads signed displacements relative to 939ef0 and 939f0c,
then follows the RIP-relative LEA to each little-endian u32 tag.
The pinned .text VA exceeds file offset by 1000 hex, .rodata by zero.
A first replay stopped on entry zero because it only recognized short
jumps. Both zero entries use E9 (5aaa8f4 and 5aaad24). The corrected
walk handles rel32, rel8 and fallthrough and requires a known join.
Both tables give identity tags. Indices 0,2,3,4 converge at 5aaaa60
and 5aaae88. Only 1,5,6 reach 5aaaa9a and 5aaaec2. After their tag,
offsets 18 and 20 hex feed 5822910 at 5aaaabd and 5aaaad6 or 5822b90
at 5aaaee5 and 5aaaefe. Failure of the first bypasses the second.

## Comparison limits

For each pair branch the replay crosses 192 values near powers of two
and width boundaries. Four unit cases complete the sample. It compares
the fork to target-derived tags and shapes plus separate buffer and size
models, checks decoding and tail exhaustion, and varies headroom from
0 through 21. Overflow compares retained count before failure. Short
slice handling and rejection of impossible tag/shape combinations
before any output are Rust API checks only. Standard config, valid
target variants, no panic, ABI or allocation equivalence. No masks,
new byte windows or full gate requested. Next follow both peer collection
representations into their row writers and check ordering and lengths.
