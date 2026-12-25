# RE-002 #11391 · Callers of the nine pinned-pointer sort groups

Foundation / native-libraries. Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis base c3ac493c51c50353588fb46d40833f6b4db7582b. Identical replay on
1c11f174bcf211109b89a22a12b9c694346c5105.

## Reproduce

At the repository root with Python 3.12.3, Capstone 5.0.7 and GNU readelf
2.42, run

    p=research/work-items/RE-002-i11391-package-override-pairs/pinned-sort-callers
    make fde-index
    python3 "$p/replay.py" > work/callers-91.log
    cmp work/callers-91.log "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Static only. The sibling pinned-pair-sort replay supplies the 27 helper
addresses already matched by the GCC build. The new comparison checks
the callers of those exact entries. No linker placement or masks.

## Evidence

Scan all 83,719,936 .text bytes for direct E8/E9 rel32 references to these
entries. Resolve each from the next instruction and check the opcode,
length and absolute destination by decoding from its containing FDE start.
The log includes frame hashes, exclusive ends, FDE VAs, external call bytes,
branch sites on one normal path and complete release loop bytes.
Target file offset equals ELF VA minus 4096.

Nine helper frames account for 27 internal calls. The other 23 frames
have 72 direct calls, comprising 24 to introsort and 48 to insertion sort.
All nine groups have callers. In group order the external introsort counts
are 3, 2, 3, 1, 1, 7, 5, 1 and 1. Frame 0x5dcc9e0 contains two sites.
In 0x5d50470..0x5d506a8, calls at 0x5d504ef, 0x5d5050f and 0x5d50606
can all reach the loop at 0x5d50580 after returning.

## Implementation and comparison

The 24 loops load RDI from the first word, call through the second word,
advance by 16, compare with the end and branch back on inequality.
Two loops preserve RAX through R14 or R15. The other 22 use a callee-saved
cursor directly. This supports the pair layout and release operation in
the vendored RocksDB db/pinned_iterators_manager.h ReleasePinnedData.
Every recorded call displacement rejects a one-bit flip. Removing the last
byte or flipping the back edge rejects each of the 24 loop patterns.

## Results and limitations

The earlier comparison ended at the helpers. The new paths connect all
72 external call returns to 24 callback loops, three per loop. Search
follows both conditional successors, direct jumps and call fallthrough.
It establishes graph reachability, without proving branch feasibility,
dynamic invocation, callback identity, exception flow, unique compaction
semantics or full caller equality. Indirect references and other entry
addresses are outside the census. No registry additions or gate requested.
Next compare both fields in the duplicate-removal paths before dispatch.
