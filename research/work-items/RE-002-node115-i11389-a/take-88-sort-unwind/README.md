# RE-002 #11389 · Which vector is dropped before Take on sort failure?

Foundation, Rust core and alloc. Linux x86-64 #115 ELF VAs. SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9c385b2678d7c4d195a77283a5d3ee991d556194.

## Evidence

The existing node115-w20-unattributed-a-2f12b90 uses a log4rs Chunk
compiler candidate. An equal-sized type alone cannot identify the vector.
The FDE [0x2f10640,0x2f10aa7) connects this cleanup to the same vector
that feeds the row88 collector. At 0x2f1091e the output pointer is
rsp+72. The next loads get data and length at +80 and +88. The unsigned
thresholds at 0x2f10944 and 0x2f10a28 select no sort below 2, the direct
0x2eda1b0 path through 20 and slot 0x64e8b90 from 21 (RELATIVE 0x2eeeee0).

The LSDA at 0x2918e8 routes [0x2f10a48,0x2f10a69) to 0x2f10a8c.
That includes the allocation failure and large sort calls. The small
sort at 0x2f10a3e falls outside. The pad passes rsp+72 to 0x2f12b90,
then resumes. A second panic in the drop reaches 0x2f10aa1. In contrast
the optional Take call at 0x2f109c5 lands at 0x2f10a6e, which checks
R15 and releases a separate buffer. The vector has already moved.
See ../take-88-guards for the 5000 limit and source reset.

The large sort's own scratch triple at rsp has zero length at
0x2eeef74. Its cleanup calls 0x2eee4a0 at 0x2eeefeb. Both drops
share the same 12-byte LSDA content (0x291914 and 0x28fe98) and
the 0x2ee8820 slice, but exchanging their code fails at offsets
7, 26, 60, 63 and 86 after placement (R14/R15 allocation).
Keep the earlier scratch probe for that separate target.

## Implementation and comparison

Use the independent ../take-88-guards/take.rs and ../take-88-slice/owners.rs
with five codegen units. The earlier eight-unit Vec drop was 86 bytes
and called an intermediate destructor. Follow the five-unit object's
actual symbol including LLVM suffix past a competing 953-byte slice.
The selected vector calls the 934-byte slice with pointer and length,
then releases capacity times 88 with zero flags on either exit unless
capacity is zero. Both builds agree on all placed bytes.

| FDE start | Raw | Placed |
| --- | --- | --- |
| 0x2f12b90 | 76/92 | 92/92 |
| 0x2ee8820 | 890/934 | 934/934 |
| 0x2ecf610 | 342/350 | 350/350 |
| 0x2ee7f30 | 148/155 | 155/155 |
| 0x2f0a890 | 906/938 | 938/938 |

S+A-P, no masks. Use previous row helper VAs, RELATIVE slots and PLT.
Duplicate panic records use iterator xrefs as in ../take-88-slice.
The 27 omissions, 2469 code mutations, 12 vector LSDA mutations and
substituting row for slice all fail. Caller LSDA decoding is static
and limited to call-site entries. No captured code runs.

## Reproduce

From root after make fde-index, Python 3.12, binutils 2.42, Capstone
5.0.7 and rustc 1.95.0. Flags, object hashes, raw hex and disassembly
are in offline.log. Compare two fresh temporary builds.

    d=research/work-items/RE-002-node115-i11389-a/take-88-sort-unwind
    python3 "$d/owner.py" | diff -u "$d/offline.log" -
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Controller handoff

Retain the existing comparison length. Annotate 0x2f12b90 with this
caller-backed row88 alternative and review the two LSDA ranges for
overlap. No original type, complete caller, allocator identity or gate
claimed. Next close the small-sort comparator edge at 0x2eda1b0.
