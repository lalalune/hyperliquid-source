# RE-005 | GossipRpcRequest through the fork slice decoder

Serialization, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 5e918161e4cad15fe6f0d3c4877db4e83bfda2a8.

## Evidence

Change types: non-ui
Test results: 61 passed per profile, 53760 differential cases passed.
Proof of change: src/bincode-fork/src/de.rs now accepts the request via
Decode and decode_from_slice. Previously only a standalone request reader
was available. tests/request_prefix.rs distinguishes 11 consumed bytes
from 20 charged and checks refusal before the second scalar at limit 19.
Runtime logs: check.log from local Rust only and static GNU inspection.

## Reproduce

Run from the repository root on Linux x86-64 with the hydrated ELF.

    bash research/work-items/RE-005-node115-bincode-fork-codec/request-prefix/check.sh

Versions, input hashes, locked offline dev and release runs, FDEs and
raw instructions are in check.log. ELF VAs 4e4a284..4e4a330 show the
limited zero-selector caller starting at charge zero, calling 5aac6a0
and subtracting remaining length on success. The complete decoder FDE
ends at 5aac7b7. After 5821150 returns success (12 hex), tag zero
reaches two separately guarded 5821250 calls. Tags one and two write
just their discriminants. The fallback writes error 5, the index,
the 16-byte string at 4519b0 and the descriptor at 456bb0. Names follow
RE-005-node115-transport-runtime-logic-wave3-byte-matches. The fields
are exposed in observed order without imposing round validity.

## Implementation and comparison

diff.rs uses node115-gossip-rpc-request as the independent logical
reference. It compares typed values and active error fields, cursor and
charge over 3 field positions × 256 markers × 10 suffix lengths × 7
limits. Deliberate reference charge corruption fails on the first input.
No native execution, ABI comparison, masks, new compiled window or gate.
Only standard slice decoding is validated. Other selector paths and
transport side effects remain open. Next pair the size and vector writers.
