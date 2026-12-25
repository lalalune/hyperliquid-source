# RE-002 #11389 · Which destructor owns the sorted vector on clone failure?

Foundation and info-api. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a1c8816de88b97833bb7f50305ea428ca44ac5a4. Static linked ELF VAs.

## Evidence

The previous [vector comparison](../take-88-vector-cfi/README.md)
stopped at the inner collector's 0x2ee9260. Here the outer caller
[0x2f10640,0x2f10aa7) passes rsp+72 to the collector at 0x2f1092b.
Its LSDA at 0x2918e8 protects offsets [1032,1065), covering allocation
error at 0x2f10a50 and long sort at 0x2f10a63. Short insertion sort
at 0x2f10a3e lies outside. Landing pad 0x2f10a8c passes that same
vector address to 0x2f12b90. The drop call has action 1 to 0x2f10aa1.
By contrast Take at 0x2f109c5 lands at 0x2f10a6e, testing r15 before
sized release of r13. This distinguishes ownership before and after
handoff to the consuming iterator.

## Implementation and comparison

Rebuild the MIT Output model from take-88-vector-pad twice with four
CGUs. Reuse the preceding frame comparator with the new FDE coordinates.
No masks. Apply S+A-P to the slice call to 0x2ee8820, two release fields
via 0x64df4a0 and resume via 0x63f0a50. Recompute the backward CIE
distance and PC32 code, LSDA and personality references. Check the
header entry at 0xbf3904 separately as a layout calculation.

| ELF VA | Record | Raw equal | Placed equal |
|---|---|---:|---:|
| 0x2f12b90 | Vec drop | 76/92 | 92/92 |
| 0x11bfa90 | FDE | 49/60 | 60/60 |
| 0x291914 | LSDA | 12/12 | 12/12 |
| 0x103d604 | shared CIE | 28/32 | 32/32 |

CGU 0 matches frames but differs in code at offsets 7,26,60,63,86.
CGU 3 matches both. Field omissions and single-bit changes per byte
fail. offline.log contains bytes, build options, hashes and site ranges.

## Reproduce

From root with Linux x86-64, Python 3.12, Capstone 5.0.7, binutils
2.42 and rustc 1.95.0. Only rebuilt Rust tests run.

    make fde-index
    p=research/work-items/RE-002-node115-i11389-a/take-88-hit-cleanup
    python3 "$p/check.py" | diff -u "$p/offline.log" -
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Results and limitations

Annotate node115-w20-unattributed-a-2f12b90 with this caller and
alternative Output attribution. The existing log4rs Chunk label alone
cannot identify an original type. No extra code coverage or gate.
Outer caller identity and allocator internals remain open. Next test
the normal return's byte ownership and count across the 5000 limit.
