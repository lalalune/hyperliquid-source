# RE-008 #3926 retained attachments and proof handoff

Consensus Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 38f9775c7016a73ee83c1351f1fb6619af016352. MIT Rust.

## Evidence

The header stage previously stopped before attachments. Now
src/node115-certificate-caller/src/retained.rs connects the ordered
attachment checks and signed child to replay_caller. This extends
RE-012 gossip-client-batch tag evidence to the caller's exact result
buffer, including retained bytes and repeated child digest.

At ELF VA [0x4fadcc0,0x4fae0fb), flow.py follows both successors
without executing target code. All 227 instructions are statically
reachable, with 23 jumps and one return. The update and finish slots
resolve to 0x5cda910 and 0x5cdad40. The copy slot imports memcpy.
The 0x88 rate, delimiter 1 and raw input agree with Keccak-256.
After the 40-byte stride increment, 0x4fadf4b reloads the declared
hash from the prior row. Tag 24 writes only bytes 0 through 32.
Count or ordered-list mismatch writes only 25. Absence on the final
row writes 27. Nonfinal success writes 46.

At 0x4fae0ae the digest descriptor points at owner+16. The saturated
successor uses owner+0x60 or +0xb0 even when a different QC supplied
the continuity round. At 0x4fae0f1 the result pointer is passed
directly to 0x4fae100. The jump at 0x4fae0f6 leaves that buffer intact.

## Reproduce and limits

Run from root on Linux with Go's vendored x/crypto and cached Rust dependencies
`bash research/work-items/RE-008-node115-block-certificate-caller/retained-proof/check.sh`.
[Offline log](offline.log) preserves disassembly, relocations, tool versions,
hashes and locked Cargo results. 19 tests per profile passed. Five Go
vectors cover 0, 135, 136, 137 and 272 bytes. tests/proof.rs includes
160 declared-hash corruptions, five list/flag/storage cases and
2 layouts × 6 round pairs × 5 child outcomes, checking callback
order, slice identity and all 72 output bytes.

Resolved slices assume valid native lengths. A missing backing slice
on the comparison path is a harness error. Signed and nested gates,
block digest and slow initialization remain callbacks. No captured
execution, compiled identity, masks, complete helper closure or gate
claimed. Next trace the outer adapter's success and rejection stores.
