# RE-001 · #3906 · Where do the 20 key bytes land at 0x596c600?

Foundation candidate, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 3a2ab957b183a2955a8848616ff36a956d078d9c. Static decode only.

## Observations

The caller at VA 0x4bffd45 in 0x4bffc10 calls this complete FDE
[0x596c600,0x596caf5), file [0x596b600,0x596baf5).
The code decrements the remaining count before the key call. At
0x596c7a8 it calls 0x479cce0 with User (0x45a0ec, length 4).
Only tag 9 continues. At 0x596c82f the call to 0x4973dc0 reuses
rsp+0x48. A zero little-endian dword at return offset 36 takes
the error branch. K and V below denote the two successive return
images. All intervals exclude their upper bound.

| Destination in 72-byte row | Origin before optional growth |
|---|---|
| 0, 1, 7 | K[1], K[2], K[8] in r12b, r15b, r13b respectively |
| 2..7, 8..12 | K[3..8], K[9..13] via individual spills |
| 12..20 | K[13..21] via r14 then rsp+0x28 |
| 20..22 | rsp+0x30..32 via rsp+0x80 |
| 22..24 | rsp+0xe0..e2 via rsp+0x18 |
| 24..60 | V[0..36] staged at rsp+0xe2 |
| 60..64, 64..72 | V[36..40] in ebp and V[40..48] via rsp+0xb8 |

The two stack holes supply actual stores at 0x596c713 and 0x596c727.
Neither has a preceding producer on this success path. The latter
store also supplies the first six V bytes. The overlapping SIMD writes
at 0x596c73e and 0x596c74b agree at row offsets 44..48.
Both failure paths converge at 0x596ca13 and put the failing image's
first 32 bytes at result+8, followed by tag 1 at result+0.
The later 0x4dbdc20 call and duplicate key branch are outside the model.

## Interpretation and limits

This supports an ordered key copy and four padding bytes. The prior
register rotation gives no reason to permute key bytes in Rust.
The model uses zero placeholders only for offsets 20..24 after checking
their distinct origins. It treats other helper bytes as opaque, including
any internal padding. It assumes normal ABI preservation and successful
growth. The trace follows selected branches and fixed address expressions,
not arbitrary instructions or full runtime behavior.

before.log preserves the published negative result and inventory row.
No original per-byte diff for this address was supplied by that README.
The 19-byte discrepancy remains open. No machine code comparison credit,
component ownership decision, helper implementation, relocation, data,
vtable, unwind equivalence or whole-image claim. Next compare the
12 scalar plus 8 contiguous key transfer with the prior candidate's
register allocation across the value call.

## Replay from repository root

    P=research/work-items/RE-001-i3906-115-596c600
    (cd "$P" && shasum -a 256 -c MANIFEST.sha256)
    python3 -I "$P/replay.py"

On macOS arm64 with Python 3.12.14, Capstone 5.0.7, rustup with installed
1.95.0 Linux x86-64 standard library and GNU objcopy on PATH. GNU
readelf -wf identified .eh_frame+0x6eaf54. replay.py checks the CIE
encoding and PC range directly. It streams the ELF hash and reads
focused ranges. Rust const evaluation produces a temporary object only.
offline.log gives tool versions, body hash, unmasked origins and controls.
Hex labels start at 01 for K and 40 for V. c9 through cc identify the
four stack holes. First development attempts needed stable const slice
splits and explicit register aliases for the move trace. No target runs.
