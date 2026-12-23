# RE-001 #11364 · Independent placement of all three #115 CIEs

Can compiler output reconstruct the complete common records including both
indirect personality displacements at the observed section placements?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base bf0aa906413e5f939677e90712503e713629347f. Independent MIT probes.
Change types: non-ui. Whole-node acceptance remains open.

## Proof of change

The RE-002-i11364-uncompared-records packet corroborates the issue scope
offline. RE-001-node115-ehframe-cie-census parses the target and
RE-002-i3929-release-relro-vtable-unwind-audit partitions its references.
tools/unwind_compare_115.py compares common records with blank_personality
and checks names separately. The base catalogue has zero .eh_frame data
windows. This test supplies three complete source-derived placement candidates
including the eight displacement bytes. No new function matches are claimed.

## Test results and runtime logs

From repository root, Python 3.12.3, pyelftools 0.32, rustc 1.95.0
(59807616e), g++ Ubuntu 13.3.0-6ubuntu2~24.04.1, GNU readelf 2.42.
Static only. Run with bash.

```sh
set -e
p=research/work-items/RE-001-node115-i11364-a
mkdir -p work/i11364
python3 -B "$p/replay.py" >work/i11364/result.log
cmp "$p/result.log" work/i11364/result.log
cmp "$p/candidates.tsv" work/i11364/candidates.tsv
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Equivalent compiler commands and inspection with the same p variable

```sh
rustc +1.95.0 --crate-type lib -O --emit=obj "$p/probe.rs" -o work/i11364/rust.o
g++ -O2 -c "$p/probe.cc" -o work/i11364/cpp.o
readelf -Wr work/i11364/{rust,cpp}.o
readelf -Wr artifacts/node/115/hl-node | grep -E '^00000000064(efa28|fee68)'
```

make doctor passed. make verify stopped at the existing tools/elf_index.py
packet digest mismatch. No shared inputs changed.

## Observations and limits

The Rust wrapping sum supplies zR. Dropping an owned buffer across a callback
and a C++ scope guard supply identical unplaced zPLR records. For each object
the PC32 relocation at record offset 19 identifies DW.ref and its absolute
pointer relocation names the personality. The target RELATIVE relocation to
the catalogue-authenticated Rust personality at 0x5cad7b0 identifies slot
0x64efa28. The dynamic R_X86_64_64 import of __gxx_personality_v0 identifies
0x64fee68. Neither slot comes from decoding a target CIE displacement.

Trying each source at every target CIE boundary gives one exact match each
using signed slot minus field VA with zero addend. No masks. 24 bytes raw
equal and two 32-byte records equal after placement. Independent backward
references partition 135313 FDEs as 82631 plain, 48005 Rust and 4677 C++.
See result.log for bytes and rejection of swapped slots, PC errors and
one-bit mutations at all 80 nonrelocated byte positions. candidates.tsv
uses exclusive ends and object offsets within .eh_frame.

This establishes compatibility given target layout. It cannot identify
original source units, predict linker layout, validate individual FDE programs
or LSDAs, or establish whole-section equality. No registry or gate changes.
