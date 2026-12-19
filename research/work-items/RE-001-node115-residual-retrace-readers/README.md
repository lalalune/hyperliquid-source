# RE-001 #3929 — RetraceLimit in the 404-byte MessagePack readers

Orderbook, static Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8310eb9258. Two empty-attribution FDEs from residual-ledger-s3.
ELF virtual addresses with exclusive ends. No gate request.

## Observations

| Visitor | Caller | Site | Px reader |
| --- | --- | --- | --- |
| 0x2d13840..0x2d13926 | 0x17b1fc0 | 0x17b2093 | 0x17c0230 |
| 0x2d13930..0x2d13a16 | 0x17b53f0 | 0x17b54c3 | 0x17f3ed0 |

Both call the field reader at 0x195ba50. Calls at 0x195be71 and
0x195befb reach 0x2d12dd0. The call at 0x195bf26 reaches 0x2d12ea0.
These tag handlers match the probe's visit_bytes and visit_str.
The visitors pass Px from 0x5f4208 and Decibps from 0x60e186 to the
two payload paths. The latter uses the shared 0x17c0c10 reader.
The verifier checks both literals in the objects and the capture.

## Interpretation and controls

This supports the derived RetraceLimit visitor with Pct(Decibps)
and Px in RE-001-node115-residual-retrace. Both 404-byte caller
functions agree on 368/368 bytes outside fields and each object
calls the selected visitor symbol at the observed offset. The other
packet's callers measured 432 bytes in the capture. The six distinct
helper bodies here also qualify locally, including two 2515-byte Px
instances. No caller or helper credit. The allocation of PerpMarket
and SpotMarket symbols is conventional. Neither the two identical
compiler bodies nor these call relationships uniquely determine it.

Two ThinLTO links agree. Each visitor matches 210/230 raw and 210/210
outside three PLT32 and two PC32 fields of width four with addend -4.
All destinations are checked. CFI agrees apart from record links
and initial PC, with no LSDA. Changed lengths, exchanged displacements
and 460 single-bit mutations fail. comparison.json retains target hex,
relocations, comparison results, FDEs and helper measurements.
bodies.bin stores the shared unlinked code once for two target ranges.

## Reproduce

Linux x86-64, Python 3.12, Capstone 5, pyelftools and rustc 1.95.0
(59807616e). Run from repository root with fresh work directories.
The existing MIT harness uses locked offline Cargo, checked overflow,
opt-level 3, v0 mangling, ThinLTO and 16 codegen units. The prior
primitive Pct(u64) control produces 413-byte visitors. Only objects
and static evidence are inspected.

    set -eo pipefail
    p=research/work-items/RE-001-node115-residual-retrace
    q=research/work-items/RE-001-node115-residual-retrace-readers
    (cd "$q" && sha256sum -c MANIFEST.sha256)
    bash "$p/build.sh" work/retrace-candidate
    bash research/work-items/RE-001-node115-residual-untriggered/build.sh work/retrace-old original
    python3 "$p/check.py" work/retrace-candidate work/retrace-old
    python3 "$q/check.py" work/retrace-candidate | diff -u "$q/offline.log" -
    python3 tools/byte_window_overlaps.py
    make verify catalogue-check

Add --register to the last check.py before make catalogue for
initial registration. Transitive references, caller and helper CFI,
vtables, linked data and runtime behavior remain open. Next check
the market-specific field order in 0x1bdfae0 and 0x19879b0.
