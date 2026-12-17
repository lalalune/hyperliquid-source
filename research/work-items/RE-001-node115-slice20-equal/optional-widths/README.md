# RE-010 #3914 — Distinguish tag 46 and 72 optional widths

Linux x86-64 #115 l1-shared SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 601ba7366f6849dd7d4e3bdb7ae7bdd794da6434 handled tag 55 but
neither of these arms. Added src/node115-slice20-equal/optional_widths.rs
and exported it from lib.rs. Inputs already have matching tags.

## Evidence

Change types: non-ui

Proof of change: Run
`bash research/work-items/RE-001-node115-slice20-equal/optional-widths/check.sh`
from repository root. [offline.log](offline.log) retains original ELF VAs,
bytes and four success predicates via optional-tail/predicates.py. Uses
inline-fields table replay and byte-slices FDE and dynamic relocation
checks. In 0x5378220..0x537aa59, code file offsets equal VA minus 4096.
Table 0x922128 slots 26 and 52 lead to 0x53792d3 and 0x5379206.
For tag 46 the SIMD mask tests 20 bytes at +16, then +8 decides
whether to compare a dword at +12. For tag 72 the +40 byte length
guards bcmp (+32 pointers) via GOT 0x64df9f8 at 0x537921e. Zero
continues to +8 selection, with a present path via 0x5378f78 and
0x537917c comparing a qword at +16. Both absent paths use 0x537932d.
Presence means dword one on R13 and nonzero byte on RSP+8, offsets
relative to each record. Equal continues at 0x53786c0, else 0x5379d60.

Test results: 3,840 fixed and 34,560 variable comparisons passed, both
orders of eight synthetic markers, one-byte changes at +12 through
+39 and count changes, lengths 0..8 for the variable case. Synthetic
pointer slots contain the bytes. Invalid markers only probe widths.
Eight one-bit corruptions rejected. Locked debug and release tests
passed 14 each, fmt and Clippy passed.

Runtime logs: offline.log preserves versions, fixture and module hashes,
duplicate identical object builds and comparison. Probe tag72 has one
bcmp GOTPCREL relocation at +0x1e. For tag46 compare.py aligns all nine
SIMD predicate instructions by order, from the first load to cmp inclusive.
Five whole instructions (21 bytes total) match without masks, including
17 consecutive bytes at 0x53792ef and source +0x18. Four loads differ
in register and offset encoding. Target 45 bytes, source 41. No complete
window, ABI, libc, runtime, full tracker identity or gate claimed.
Next resolve the sentinel at tag 116 entry 0x5379937 and 0x5379acc.
