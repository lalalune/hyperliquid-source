# RE-006 #3915 · Lookup result and client ID in orderbook admission

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 84e1b55c107df4e099363753a37ffa85e6ef15f8. Independent Rust in
src/node115-order-group-admission/src/conversion.rs with unchanged lockfile.

## Evidence

Change types: non-ui

Proof of change: The base stopped after scaling and required an external
decision before success. after_lookup now returns the exact rejected
destination or the reused helper slot for continuation. Distinct initialized
images expose copying the wrong buffer. The client ID name follows the
exchange-perp-orders packet. Byte offsets and comparisons are observations.

In the 0x517b760 FDE, ELF VA 0x517b776 saves the input in R15 and the
destination in RBX. 0x517b796 reads +36, spilled at 0x517b851 and reloaded
at 0x517b8ec or 0x517bab2. The call at 0x517bb28 uses RSP+96 for the
0x5aed4a0 output. A word other than 0x1a2 jumps to 0x517bf81..0x517bfd7
and copies seven vectors before returning through 0x517b83c. Otherwise
0x517bb3a..0x517bb66 checks tag 1, reuses the first vector for bytes
[37,53) and branches on a full zero mask. 0x517bca7 writes just the
0x84 word to the destination. Continuation reaches the 0x5aed7f0 call.

Test results: From repository root run
`bash research/work-items/RE-010-node115-order-group-admission/lookup-client-id/check.sh`.
[offline.log](offline.log) records FDEs, toolchain, bytes, 13 tests per
profile, Clippy and static operand replay against the linked Rust library.
360 cases per profile cover each single nonzero lane, asymmetric and zero
vectors, four tags including out-of-domain probes, and five statuses.
All 40,680 response bytes agree per profile. Six re-decoded displacement
corruptions break the label projection.

Runtime logs: [offline.log](offline.log) with working directory redacted.
Static analysis only, VA minus 4096 in this text segment. No captured
execution, native byte comparison, masks, relocation closure, registration
or gate. Inactive bytes have no inferred meaning. The caller supplies the
lookup image. Next resolve its producer at 0x5aed4a0.
