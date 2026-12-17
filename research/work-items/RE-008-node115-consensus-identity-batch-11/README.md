# RE-008 · #3926 · Vote batch lookup at 0x2e1f740

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `8afb1f76e`. Can the primary and fallback descriptor lookup retain
both search boundaries and match all 613 bytes of the caller?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) includes the old 611-byte
control and original trace, two fresh builds, all 1,523 byte-position
controls and the locked consensus crate tests. Repository checks run separately.

Proof of change: [Lookup](../../../src/node115-consensus/src/voting/batch_lookup.rs),
[comparison](records.json), [unlinked caller](rebuilt.hex) and
[existing caller tests](../../../src/node115-consensus/tests/vote_batches.rs).

Runtime logs: [Rust tests and static ELF comparisons](validation.txt).
No captured execution, chain data or networking.

## Findings

The [earlier packet](../RE-008-node115-hotstuff-vote-and-qc/batch-lookup-2e1f740/README.md)
located the two-byte discrepancy at 0x2e1f964. The fallback ring access
in the target copies r12 to rax and addresses the head through rax.
Using Option::or_else compiled to a single add through r12. Making
primary success an explicit branch restores the observed copy and the
seven affected jump displacements. Both forms skip fallback on a primary
hit. The Rust vote test crosses both storage types and checks wrapped
rings and primary shadowing.

The [verifier](verify.py) checks the direct calls at 0x2e07db3 and
0x2e08156, reconstructs the earlier source form in memory, authenticates
its original source digest and requires the old compiler body to reproduce
the negative result. To replay the historical comparison use
`--historical` below. The earlier script reads a live source path and
expects the old digest, so this mode runs it in isolation with that source
and compares its entire output to the saved trace.

The new caller spans 0x2e1f740..0x2e1f9a5. It matches 597/613 bytes raw,
597/597 outside the two GOTPCREL and two PLT32 fields, and 613/613
after resolving S + A - P. The PLT32 symbols lead to the two freshly
compiled searches placed at 0x24c87d0 and 0x24c4f90. Both agree with
their original source body hashes and match all 455 bytes after placement.
All twelve GOT references across the three sections point to the
memcmp import at 0x64dfb50. A mutation at each byte must fail full
comparison. Only mutations inside real RELA operands may pass the mask.

One new relocation-qualified caller. Both searches remain under the
existing foundation registrations. The imported implementation, ownership
of descriptors, map population, unwind records and full identity gate
remain outside this comparison.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-11
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py" --historical
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make catalogue && make verify test catalogue-check
```
