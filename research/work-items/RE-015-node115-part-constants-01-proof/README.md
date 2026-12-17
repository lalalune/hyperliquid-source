# RE-015 #3909 — Chain identifier depth in constants

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and interpreter base 5978c354e7b99cf9945660656bae326472edcff3. The change adds a bounded
MessagePack API to src/node115-chain-name-codec/src/msgpack.rs and tests.
The crate uses core and alloc with no external Cargo dependencies. lib.rs
provides the ChainName conversions. locus.rs models JSON traversal and its
depth handling is separate. The existing chain-decode-emulation packet
fixes depth at 1024. Can a Chain identifier spend the last unit, and what
does a caller observe after failure?

## Observed in original ELF virtual addresses

offline.log records Capstone x86-64 disassembly, direct calls and whole FDE
hashes. verify.py reads actual .eh_frame ranges, checks complete linear
instruction decoding and direct jump destinations within each range. The
two Locus sites 0x332d195 and 0x332f373 call 0x2f35c20. The direct path
calls 0x3183e50 at 0x2f35cee. A single-entry map clears the peek marker at
0x2f35e26 and calls 0x4680060, which calls the same identifier at 0x4680077.

The map, array and extension paths load a word at reader +0x22 at
0x3183f4f, 0x3183faf and 0x3184344 respectively. Each tests for initial
zero, decrements, stores and returns byte 8 at 0x318435a on exhaustion.
Map and array visitor errors jump to 0x31843f0, bypassing 0x3184473.
The extension return increments at 0x31843d0 even for error 6.
Length truncation precedes these checks. The enclosing enum map skips
this charge. The 03 to 90 key mutation leaves the nil unread.

depth.txt contains 111 inputs at budgets 1, 2 and 65535. The last column
records the visited check VA or zero. Rust compares tag, pointer advance
(also checked against remaining input) and final word. 70 rows yield
tag 8. Previously those complete container headers always gave InvalidType
(tag 6) and the API exposed no remaining word. The verifier also rejects a
corrupt expected tag. The original decoder entry point keeps budget 1024
for compatibility with the earlier vectors.

## Interpretation and limits

DepthLimit and the visitor names are inferred. The verifier uses the
existing RE-015-node115-chain-decode-emulation Run harness and tools/x86_115.py
as static interpreters, with fresh reader, no cached marker, synthetic memory,
and their formatter, allocation, reallocation, release and copy stubs.
No native target execution. Zero entry takes a separate branch on container
input and is excluded by NonZeroU16. No panic semantics, allocator behavior,
full reader state, indirect CFG completeness or compiler identity claimed.
No normalization, new registered bytes or gate changes. The three leads
0x2f35c20, 0x332c430 and 0x2fc21d0 remain unregistered in the inspected
catalogue. 0x3183e50 already has a partial dependency comparison.
Next trace the caller's initial depth and recovery after a failed field.

## Replay from repository root

Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 (59807616e).
Use --write on verify.py only to regenerate depth.txt.

~~~sh
p=research/work-items/RE-015-node115-part-constants-01-proof
make doctor
make verify
python3 "$p/verify.py" > work/part01replay
diff -u "$p/offline.log" work/part01replay
cargo +1.95.0 test -j 2 --offline --locked --manifest-path src/node115-chain-name-codec/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

rust.log retains test result lines and the focused test name.
