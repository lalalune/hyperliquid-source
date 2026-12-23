# RE-008 #3926 peer ring admission on #115

Linux x86-64 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Worker part-consensus-16. The original peer-address-admission crate used only a
logical BTreeMap and a pack helper. Its contract tests did not exercise a
physical split or distinguish an in-range insertion index from a hit.
The new lib.rs path uses core and alloc from Rust 1.95.0, with no external
dependencies. tests/ring.rs uses std for the synthetic fixture.

## Observations

The empty seed catalogue supplies no boundaries. The two .eh_frame headers
agree with work/index/node-115-fde.tsv. The verifier decodes both extents
and checks direct branch destinations against instruction starts. At
0x2a593cc and 0x2a5941a the owner passes +0x6b0 and a stack key to
0x57f8e00. Both continuations reject AL bit zero set before checking RDX
against +0x6c8. They add +0x6c0, subtract capacity once when needed,
and use a 24-byte stride with a DWORD at +20. The first miss jumps via
0x2a59461 to 0x2a5947b. The second goes to 0x2a5963e.

At 0x57f8e34 a length exceeding the remaining contiguous space falls
through to compare the first physical slot against the key for 20 bytes.
Equality jumps straight to the return sequence with the first segment
length in R14. The second segment path adds that length at 0x57f8fd7.
RDX therefore carries a logical position even across the split.

## Interpretation and limits

The [prior lookup analysis](../RE-008-node115-peer-address-admission/README.md)
supports interpreting the fields as identity and IPv4. The existing
[layout probe](../RE-001-node115-alt-l1map-rows/README.md) already registers
node115-alt-l1map-rows-57f8e00. This independent comparison binds that
helper to the peer implementation. No new registration or gate credit.
Sorted unique keys and valid container metadata are assumed. A Rust
Result distinguishes a hit from an insertion point. Missing and mismatch
remain diagnostic distinctions in Rust. No identity claim for the entire
caller, tree path, locking, map updates, authentication or live behavior.

## Evidence

Change types: non-ui

Test results: Linux AMD64, run from repository root with
`python3 research/work-items/RE-008-node115-part-consensus-16-proof/verify.py`.
See raw.log for both locked offline Cargo commands, tool versions and results.
The new test checks 64 hits and 72 misses across eight head positions plus
an empty ring. Keys differ at byte 19 across the unsigned 127/128 boundary.
The existing four tests pass in both profiles.

Proof of change: The verifier builds lib.rs with rustc +1.95.0 --edition=2024
--crate-type=lib --emit=obj -Copt-level=3 and compares ring_search to the
whole 492-byte helper. A preliminary opt-level=2 build emitted only 476
bytes. At level 3 raw equality is 477/492. All 472 non-relocation bytes
agree. Five GOTPCREL fields resolve via the target memcmp GLOB_DAT slot
using slot minus four minus field VA. All 492 bytes then agree without
masking. In-memory flips to the comparison width and a displacement each
fail the same comparison independently of the ELF digest. Only the
independent Rust tests execute. No target execution or dynamic differential.
