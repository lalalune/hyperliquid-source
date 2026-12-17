# RE-005 | Nested status sizing and emission

Serialization fork on Linux x86-64, node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
against bb84d3134ab691e1b5bf8f2530b6a31eac42f4d5.

## Evidence

Change types: non-ui
Proof of change: the decode-only GossipStatusWire now implements Encode
in src/bincode-fork/src/enc.rs. GossipResponseRef::Status wraps a borrowed
body or absence for encode_to_vec_sized. See tests/status_writers.rs.
Test results: 65 passed per profile, 65610 present bodies and 3214890
counter states matched. Inverting the inner marker fails on the first case.
Runtime logs: check.log, static reads and offline Rust only.

## Replay

From the root run

    bash research/work-items/RE-005-node115-bincode-fork-codec/status-writers/check.sh

The log gives versions, input hashes, full ELF VA disassembly of eight
FDEs, relocation and tag data. In the vector pass 5aaa8f9 loads 459fbc
(u32 two) for 5821f30. The in-memory discriminant two at 5aaa911
produces byte zero at 5aaa92d. Otherwise 5aaaa0a writes one and
5aaaa1e calls 5aa9850. Sizing uses 58220e0 at 5aaad36 and increments
once on either path before optional 5aaae46 → 5aa9710.

Both body functions read offsets 10,18,20,28 hex into four successive
u64 calls (5822910 vector, 5822b90 size), stopping on non-eight.
Only then does offset zero select the inner marker. The vector writes
zero at 5aa9984 or one at 5aa98f0 followed by offset eight at 5aa9906.
The matching size increments at 5aa982c or 5aa97a5 check for MAX first
and branch to 5aa983b (slot 64df520 resolves to 1681da0).

## Comparison limits

diff.rs crosses nine boundary values in each field with ten round
states. It compares bytes to the separate buffer writer, decodes back
through the response reader and compares success and retained count
to size-state for every headroom 0 through 48. One-byte tags have the
same increment as small scalars. Tests include absent status and a short
slice. Overflow projects the state before failure. No target panic,
allocation, invalid memory state, nonstandard config, ABI or machine
comparison claimed. The wave3 compiled windows already cover these
response and status FDEs. No masks, registration or gate requested.
Next resolve both relative tables for nested client errors.
