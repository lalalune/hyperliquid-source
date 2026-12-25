# RE-002 #11390 · From a string slice failure to range formatting

Foundation dependency rust-core, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cd02edb0c5c12fec352006e3871865e18e697813. All addresses are ELF VAs.

## Evidence

Change types: non-ui

Test results: Two identical static replays with Python 3.12.3, pyelftools
0.33, GNU ar 2.42 and Rust 1.95.0 59807616e1fa2540724bfbac14d7976d7e4a3860
(MIT OR Apache-2.0). Run at repository root with pipefail enabled.

    p=research/work-items/RE-002-node115-i11390-a/slice-diagnostics-frames
    python3 -B "$p/compare.py" | cmp - "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log records raw equal counts, lengths, target
digests and both hex streams. The replay requires byte-identical output
from ../searcher-failures including the archive and member digests.
It also uses RE-002-node115-thinlto-std-vendor-census record 131 and
its checked body. No new build or captured execution.

Proof of change: RE-002-node115-str-slice-diagnostics-source checked
selected references. Here the indirect call at 0x5cac810 goes through
0x64df670 to the shim, then 0x64e1f00 to the runtime. The runtime takes
the Range formatter address at displacement fields +840 and +964.
The formatter calls 0x1688ef0 for the start, writes two dots via slot
+24 and tail jumps to the same formatter for the end on success. The
error return bypasses that tail jump. The by-value u64 Debug body fits
both sites. The published by-reference usize candidate (831) differs at
216 positions outside its fields. This does not establish type identity.

## Implementation and comparison

| Start | Body | Raw / placed | FDE raw / placed |
|---|---|---:|---:|
| 0x16806c0 | shim | 6 / 10 | 22 / 28 |
| 0x16806d0 | runtime | 1088 / 1184 | 22 / 28 |
| 0x1687590 | string Display | 15 / 19 | 14 / 20 |
| 0x1689b70 | char Debug | 149 / 153 | 34 / 40 |
| 0x1688ef0 | integer Debug | 387 / 406 | 30 / 36 |
| 0x16891d0 | Range Debug | 62 / 74 | 36 / 44 derived |
| 0x1689420 | decimal Display | 258 / 266 | 30 / 36 |

Complete decoded FDE extents. 1,965/2,112 raw and 2,112/2,112 after
writing 41 signed PC-relative fields (destination or GOT slot minus
field VA minus four), zero masks. Repeated literals are selected by
reference. Both numeric paths use the 200-byte pair table at 0x46ea12.
The two hex alphabets at offsets 464 and 496 in section 107 are split
across distinct target placements. Wrong peer displacements fail and
each compared byte is individually flipped to check inequality.

Six ordinary frames match after CIE pointer and initial PC placement
(152/188 raw). Range section 849 differs at 39 non-field code positions.
Its ordinary frame fails after placement. The first return moves from
+54 to +57 while the final jump stays at +69. Recomputing the two
DW_CFA_advance_loc operands from the epilogues changes 0x6f/0x4e to
0x72/0x4b and reproduces the entire frame. This is a derived prediction,
not a recovered ThinLTO object frame.

## Results and limitations

Existing registered code, no added text or gate request. The CIE is
shared. Dynamic writer implementations and transitive callees remain
open. Next check the two padding helpers and their shared data references.
