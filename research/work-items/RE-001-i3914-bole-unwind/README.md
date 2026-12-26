# RE-001 #3914 · BOLE unwind records on Linux node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `l1-shared`. Static reads only. Which of four lending changes
has matching exception tables and frame instructions after placement?

| Function | Rebuilt code | Relocations | FDE bytes in node | Exception bytes | Verdict |
| --- | ---: | ---: | ---: | ---: | --- |
| 0x2bb68e0 | 2,435 | 27 | 172 | 88 | Equal |
| 0x2bb98a0 | 2,133 | 26 | 84 | 68 | Equal |
| 0x5490660 | 2,862 | 36 | 200 | 112 | Equal |
| 0x5491190 | 4,772 | 59 | 84 | 176 | Four extra padding bytes in the object |

## Evidence

Two independent builds of each existing harness select a complete compiler
function by size and non-relocation bytes. The original recipes supply the
[separate and inlined attempts](../RE-001-node115-bole-three-attempts-with-caps/),
[capped change](../RE-001-node115-bole-capped-change-2bb98a0/) and
[simulation](../RE-001-i3914-bole-three-attempt-5491190/). The verifier
checks field widths and compares range, normalized CIE, personality,
unwind instructions, exception table, types, filters and decoded call sites.
[records.json](records.json) retains the unplaced compiler data.

The simulation emits an 88-byte FDE. The node has 84 bytes. The
instruction streams agree up to the node's end. The last four extra
bytes are DW_CFA_nop. Removing just these four bytes and adjusting the
length yields the target record after placement. The control rejects
a nonzero tail. The [verdict](results.tsv) retains the padding difference.

The data registry already includes the frames at 0x1187d2c and 0x135336c.
They receive no further credit. The remaining two frames and four exception
tables cover 816 bytes. CIE, initial PC and LSDA references use measured
addresses. This does not establish independent placement, code identity
or any missing BOLE implementation.

## Replay

Run `python3 -B research/work-items/RE-001-i3914-bole-unwind/verify.py --rebuild` with
Cargo 1.95.0 and pyelftools. Omit the flag to replay the retained
compiler records. [offline.log](offline.log) records the two builds.
The tests corrupt the unwind program, a pointer relocation, the padding
and an exception call site separately.
