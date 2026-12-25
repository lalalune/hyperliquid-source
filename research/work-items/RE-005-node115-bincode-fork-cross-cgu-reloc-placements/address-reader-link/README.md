# RE-005 #3907 · Can the address and u64 record reach two exact Rust readers?

Serialization on Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cd02edb0c5c12fec352006e3871865e18e697813. Static comparison only.

## Evidence

The [record packet](../../RE-005-node115-serialization-addr20-u64-decode/README.md)
placed its second call by registry label. Its compiled u64 function had
226 bytes. Here LLD resolves both direct calls against definitions whose
whole FDE ranges match, including all three fast indirect calls.

| ELF VA | Inferred role | Equal bytes |
| --- | --- | --- |
| 0x29356c0 | record | 228/228 |
| 0x2cd7d20 | address | 102/102 |
| 0x2cd7ac0 | fast u64 | 229/229 |
| 0x58225c0 | slow u64 | 312/316 |
| 0x5822700 | rejection | 14/14 |

The calls at 0x29356d3 and 0x293570a reach the second and third rows.
The record tests AL against 18 after each call. Success stores the
address at +8 and integer at +32, with zero tag. Failure returns tag
one and copies error fields at +8. Names and original types are inferred.
The [record traces](../../RE-005-i3907-record-decoder-emulation/README.md)
ground cuts.rs. It checks 30 lengths times four limits for marker 253,
including charges on failure, cursor, missing count and both output fields.

## Implementation and comparison

Use the existing MIT pair.rs with the parent fork rlib and sibling
u64-reader-links/scalar.rs. Build both as crate pair to share Rust
symbol names. LLD --allow-multiple-definition selects the first
definition, PIC scalar before PIE record. Section GC drops the unused
PIE reader definitions. This deliberately tests mixed compilation
contexts. Original CGUs and linker flags remain unknown. No bytes or
symbol values are injected. Reversing object order retains an exact
record but selects a 226-byte reader. Changing either direct displacement
by one bit breaks equality.

Two builds agree. 857/889 unlinked and 885/889 linked bytes agree
without masks. Both 16-byte tables and GOT cells 0x64e6c38/40 including
RELATIVE records agree. As in u64-reader-links the two slow rejection
calls use 0x64e6c40 instead of 0x64e7f78, both resolving to 0x5822700.
Only offsets 283, 284, 307 and 308 differ. No unwind, whole ELF,
new registration or gate claim. Next test a caller with two usize reads.

## Reproduce

From repository root with work/ present on x86_64-unknown-linux-gnu,
Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 and bundled LLD 22.1.2.
Direct rustc edition 2021, opt-level 3, overflow checks and v0 symbols
for comparison, no Cargo dependencies. Only independent Rust tests run.

    d=research/work-items/RE-005-node115-bincode-fork-cross-cgu-reloc-placements/address-reader-link
    python3 -B "$d/link_record.py" >work/record.log
    cmp "$d/offline.log" work/record.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)
