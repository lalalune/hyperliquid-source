# RE-005 #3907 · Three fixed blocks with paired varints

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Serialization, part-serialization-05. MIT. Tested parent 2cb8be6cdf3fe771e6f7eea4a9d7c82d633a4e9d.
The single submission adds the Rust projection, differential test and packet.

## Question and prior scope

How does the caller at ELF VA 0x5b3e0b0 interleave integer and fixed writes,
including partial growth? The catalogue already credits 640/640 at 0x5822910
and 180/180 at 0x5822b90 in the cross-CGU work. Only the first is called here.
There are no seed candidates. Before this change node115-varint-buffer-writer
had a scalar lib.rs using core and alloc, a std allocator probe (probe.rs),
width/append tests (target_behavior_115.rs) and 3,045 scalar instruction rows
(target_emulation.rs). No external Cargo dependencies. These units lacked the
three-group caller and its cross-field refusal cases. The new test reuses
the real System recorder, guarding its fixed trace storage against excess
requests in the allocator. Excess counts still fail outside the allocator.

## Observations

offline.log gives Capstone Intel excerpts with original bytes, ELF VAs and
commands. The verifier reparses .eh_frame and walks both conditional successors
and direct jumps, taking call fallthroughs. All 136 instructions in the
585-byte FDE [0x5b3e0b0,0x5b3e2f9) are statically reachable. Six E8 calls at
0x5b3e0da, 0x5b3e0fd, 0x5b3e157, 0x5b3e17a, 0x5b3e1d8 and 0x5b3e1f7
target 0x5822910 with the vector at incoming RDX+16. Pairs of qwords come
from source offsets 800/808, 1010/1018 and 1820/1828 (hex). Each pair is
followed by memcpy via GLOB_DAT 0x64df508 from offsets 0, 0x810 and 0x1020.
Available <= 0x7ff branches to growth at 0x5963a10 with additional 0x800.
Length advances after copying. No block length or count prefix appears.

Static interpretation uses tools/x86_115.py and the existing
RE-005-node115-varint-cstring-emulation Rig with a larger synthetic arena.
It follows the writer, growth and 0x5963650 allocation adapter. Allocator,
reallocator, fatal and memcpy are hooks with checked slot bindings. 127/136
caller instructions visited. The nine at the non-8 return handler were
not exercised. No captured code ran.

## Rust comparison and controls

The original RE-005-varint-buffer-writer-115 manifest pins lib.rs. An initial
inline addition failed make verify on its digest. The final src/three_blocks.rs
module is compiled by the integration test against the unchanged library. It
is not re-exported by that library. No earlier packet changed.

write_three_blocks projects three borrowed arrays with unsigned word pairs.
Field names, Rust types and grouping are inferences. The words straddle
250/251, 65535/65536 and 2^32-1/2^32. Each case starts with c0c1. The new
tests/three_blocks.tsv encodes complete block contents as A/B/C, expanded by
the Rust test before comparing every byte. The verifier regenerates these
rows in memory and checks equality before Cargo. 26 capacities include
marker-only space and one short/exact at each copy. All 26 successes, 13
prefix and 37 payload refusals agree in both profiles on committed bytes,
capacity and request sizes. For capacity 2 the second refusal preserves
c0c1fafbfb00 with no block bytes. Native fatal snapshots are exposed as
safe errors. PayloadGrowth includes both scalar payload and fixed block.

Two corrupt instruction inputs are applied only to interpreter reads.
At 0x5b3e0ce the first word displacement changes from 0x800 to 0x808,
altering output. At 0x5b3e130 copying 2049 instead of 2048 initially escaped
the final-byte comparison because the following write replaces the extra
byte. The verifier now also checks the three copy source/size pairs and
confirms this mutant changes the trace while leaving the snapshot equal.

## Replay from root

    make doctor
    make verify
    p=research/work-items/RE-005-node115-part-serialization-05-proof
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 -B "$p/verify.py"
    rustfmt +1.95.0 --edition 2024 --check src/node115-varint-buffer-writer/{src/three_blocks.rs,tests/target_emulation.rs}

Use --write only to regenerate the TSV. offline.log includes uname -sm,
python3 --version, rustc +1.95.0 -V, cargo +1.95.0 -V and verifier output.
Both locked offline cargo test commands use two jobs. Crate-wide cargo fmt
--check reports existing target_behavior_115.rs drift. Changed files pass.

No claim of native type identity, allocator ABI, panic equivalence or
compiled-byte coverage. No masks or new registry credit. Next compare
optimized code for this caller including all twelve call placements.
