# RE-009 #3910 · Slot vector teardown

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 44136e308d. Static comparison of two Rust dependency functions in
the exceptional path of the [slot scan](../RE-009-i3910-slot-scan-match/README.md).
No gate request. These are **separate build configurations**.

## Evidence

ELF VAs, exclusive ends. Both scanner calls at 0x3d4a5dd and 0x3d4a603
reach 0x3d55e60. That wrapper calls 0x3da4c20 at 0x3d55e67 and releases
the allocation at capacity times 96. The hot loop reads the length at +16,
skips empty vectors, advances by 96 and tests the outer tag at row+56.
For nonzero tags, inner values below two skip destruction. Two calls
through the report's first vtable slot. The owned buffer path skips zero
capacity. After an exception, 0x3da4cac calls 0x3d87230 on each remaining
row. A second exception reaches panic_in_cleanup.

| Range | FDE | Model | Raw equal | Outside RELA | LSDA |
| --- | --- | --- | ---: | ---: | ---: |
| 0x3d55e60..0x3d55ebe | 0x125bfe4 | both builds, existing credit | 79/94 | 78/78 | 12 |
| 0x3da4c20..0x3da4cc4 | 0x12696f8 | single buffer variant | 148/164 | 148/148 | 32 |
| 0x3d87230..0x3d87268 | 0xe611b8 | two buffer variants | 52/56 | 52/52 | none |

## Implementation and comparison

[probe.rs](probe.rs) owns a vector of transparent row wrappers. Each
delegates destruction once to [row.rs](row.rs). The model adapts the
[iterator cleanup](../RE-009-i3910-slot-release/README.md) to delegate
the complete row. It uses an opaque 56-byte key and 32-byte success payload.
The allocator comes from the ABCI root node drop probe.

With both String and byte-vector variants, the row helper reproduces
all bytes outside its GOTPCREL. The vector loop still measures 164 bytes
but has an extra `cmp eax, 3` at +0x4f. Forty non-RELA bytes differ,
including branch displacements and alignment. CFI and LSDA differ too.
With just the String variant, the loop matches and the row helper shrinks
to 53 bytes. The reduced enum models a common deallocation operation.
It cannot represent a live tag four. Neither configuration reproduces
the entire chain. The comparison keeps all four outcomes and both
wrappers in [census.json](census.json) and the two unplaced successful
bodies in [bodies.bin](bodies.bin).

The comparator follows complete ELF FDEs and compiler STT_FUNC sections.
It checks disjoint four-byte RELA fields at addend -4 and evaluates
destination minus field VA minus four. Direct calls use the observed
call chain and _Unwind_Resume PLT. For the two runtime slots the target
RELATIVE records give 0x64df4a0 → 0x635de30 and 0x64df4c0 → 0x1680cab.
The vector loop's row destination comes from its linked call, independent
of the shorter candidate in that build. Its helper remains unmatched there.
CFI agrees allowing four trailing compiler DW_CFA_nop bytes on the two
new ranges. The wrapper needs no padding adjustment. The checks compare
CIEs including resolved personality and the LSDA bytes, reject LSDA shifts,
entry shifts and truncation, flip one bit in every placed byte and shift
each destination by one. No wrapper or twin is added again.

## Reproduce

At repository root on Linux x86-64, rustc 1.95.0 (59807616e), LLVM 22.1.2,
GNU ar 2.42, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. Rust
staticlibs use ThinLTO, four codegen units, opt-level 3 and overflow checks.
No captured program or probe runs.

```sh
p=research/work-items/RE-009-i3910-slot-vector-release
for i in a b; do
    bash "$p/build.sh" work/rv19$i >work/rv19$i.log
    python3 -B "$p/census.py" work/rv19$i >work/rvcheck19$i.log
    cmp "$p/offline.log" work/rvcheck19$i.log
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The first run used `--write`. Registration uses
`python3 -B "$p/census.py" work/rv19a --register` and `make catalogue`.

## Remaining gaps

These layout probes leave the actual error declarations, vtables, allocator
identity, enclosing native link and storage denominator open. Next test
whether a shared error type emitted in a separate crate removes the unused
comparison only in the inlined loop while retaining a 56-byte row release.
