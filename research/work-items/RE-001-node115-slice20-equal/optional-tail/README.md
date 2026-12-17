# RE-010 #3914 — Tag 55 optional value and 20-byte tail

Linux x86-64 l1-shared #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e999513030659281676ea1e3abb07c1d63403410 lacked a tag 55 path.
Added src/node115-slice20-equal/optional_tail.rs and exported it in lib.rs.

## Evidence

Change types: non-ui

Proof of change: From repository root run
`bash research/work-items/RE-001-node115-slice20-equal/optional-tail/check.sh`.
[offline.log](offline.log) records static ELF bytes at original VAs
(file offset VA minus 4096 for code), readelf FDE 0x5378220..0x537aa59
and GOT binding via sibling byte-slices. Recheck inline-fields table
0x922128 slot 35 at 0x9221b4. For already equal tags this yields
0x53795c2..0x5379614. Both byte counts (+40) must agree before the
+32 pointers reach bcmp at 0x53795da through 0x64df9f8. After a zero
result, R13+8 dword equal to one requires a nonzero byte at RSP+16
and equal +16 qwords (stack record starts at RSP+8). Otherwise
0x5379dd9 requires a zero stack byte and skips the qword. Both paths
join at 0x5379ddd..0x5379dfe then 0x53793fa..0x5379416. MOVD clears
upper lanes so combining both PCMPEQB results requires all 16+4
bytes from +48 equal. Success goes to 0x53786c0, failure 0x5379d60.

Test results: predicates.py collects both winning conjunctions from
decoded branches, loads and SIMD masks. Rust receives 9,800 synthetic
pairs with expected bits from those predicates, including all pairs
of seven markers, four lengths, ignored and participating byte flips.
Synthetic pointer slots hold the pointed-to bytes directly. Noncanonical
markers probe instruction widths only. Five single-bit corruptions
changed the predicates or failed validation. Debug and release passed
12 tests each with the existing lockfile, fmt and Clippy passed.

Runtime logs: offline.log includes tool versions, source and fixture
hashes, duplicate identical object builds and optimized disassembly.
Rust call +0x1a has one bcmp GOTPCREL relocation and the same import
as this arm. No captured execution, normalization, libc body, tracker
result, ABI identity, whole function match, registration or gate claim.
Next check the shorter optional fields at 0x53792d3 and 0x5379206.
