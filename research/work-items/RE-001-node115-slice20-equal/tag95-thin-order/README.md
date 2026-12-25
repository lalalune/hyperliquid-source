# RE-010 #3914 — Tag 95 native ordering through the last unwind rule

Linux x86-64 node #115, l1-shared investigation of a foundation dependency.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ee0e0c47cccb5b0e308a917216b92714cda23782. MIT.

## Reproduce

From root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-thin-order/check.sh`.
Static only. The cdylib is never loaded. The script retains both public Rust
entries via no_mangle in a temporary crate and preserves the bodies of
src/node115-slice20-equal/tag95_native.rs and tag95-order-cursors/order.rs.
Only the pinned rustc 1.95.0 sysroot is needed for the Rust builds.
The ELF reader and recursive data check come from
RE-001-node115-foundation-l1map-iter-cmp/rebuild.py.

## Evidence

Change types: non-ui

Runtime logs: offline.log records duplicate ThinLTO builds, versions,
SHA-256 values, complete hex, compiler relocations, referenced data and frames.
Addresses are ELF VAs. Text file offsets subtract 4096. Frame and LSDA
addresses equal file offsets. Object offsets are section relative.

Proof of change: tag95-exhaustion's standalone order had 1699 bytes
and eight node length accesses. Its initial cursor regions were 87 bytes
shorter in aggregate. With five codegen units, overflow checks and ThinLTO
the same Rust order has ten accesses including separate reads at
0x4e5c743/0x4e5c75d and 0x4e5c995/0x4e5c9c4. The direct call at
0x4e02e2d reaches [0x4e5c5a0,0x4e5cc94). This is one sufficient build
configuration. The original build flags remain unknown.

## Implementation and comparison

Test results: both sets of local objects and both libraries agree.
1744/1780 bytes agree raw. All 1780 agree after evaluating the nine
actual four-byte relocations as destination minus field VA minus four.
No masks. Use the placements established in tag95-order-edges, independently
checking memcmp and unwrap_failed slots and both Location objects including
the referenced path. These addresses depend on the target layout.
The full 27-byte exception table matches including all four call ranges.
Its section has one additional zero after the encoded length.
All 63 target FDE instruction bytes match at the same offsets, including
the epilogue formerly shifted by 82. Four extra DW_CFA_nop bytes follow
in the object. Compare CIE bytes outside the personality displacement,
check target FDE pointers and compiler section references separately.
Each low-bit change across placed code, table and target-length frame
instructions fails equality (1870 controls).

## Results and limitations

This connects the native order probe to the already registered rust-core
window node115-p03-iter-cmp-4e5c5a0. No new registration, aligned coverage
or gate. The enclosing compare function, personality target, libc and
panic implementations and whole ELF remain outside the claim.
Equality in this same build is 1651 vs 1699 bytes. Next isolate that
remaining cursor difference and check its full frame independently.
