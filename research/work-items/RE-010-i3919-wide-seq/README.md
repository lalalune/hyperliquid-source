# RE-010 #3919 · MessagePack sequence elements with out-of-line copies

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Exchange / vendored-crates. Follow the three Exchange readers from
[tracker sequence access](../RE-010-i3919-tracker-seq/) and the nested
reader family identified by the [exchange visitor](../RE-001-i11362-w05-exchange-visitor-owner/).
The functions registered here are dependency specializations.

| Parent | Output stack offset | Sequence stack offset | Bytes copied by each helper |
| --- | --- | --- | --- |
| 0x199ce60 | 0x1098 | 0x50 | 144 twice, 208, 448, 824, 2960 |
| 0x32caf70 | 0x1098 | 0x50 | 144 twice, 208, 448, 824, 2960 |
| 0x49da420 | 0x1098 | 0x50 | 144 twice, 208, 448, 824, 2960 |
| 0x1ac8460 | 0x610 | 0xf0 | 296 |
| 0x332c430 | 0x600 | 0xe8 | 296 |
| 0x49abeb0 | 0x610 | 0xf0 | 296 |

The two 144-byte calls in each outer reader lead to distinct decoders.
Their 159-byte bodies use a high-bit sentinel. The five other models use
a two-variant prefix and yield 174-byte bodies. The success path copies
the tail from rsp+80 to the output at +40. The copy size is the tail
length and excludes the leading words. It does not identify a record
type. Resolve the second object field to 0x64df508 and verify the
GLOB_DAT import name in the ELF dynamic symbol and string tables.
The first field must reach the specified decoder FDE. This leaves
decoder internals and the runtime implementation of memcpy open.

Adapt the tracker harness and its locked dependencies, compiling with
rustc +1.95.0, x86_64-unknown-linux-gnu, ThinLTO and 17 codegen units.
In the temporary dependency copies, retain next_element and any_inner
out of line and inline next_element_seed. These are experimental
inlining controls. No node execution or changes to the vendor tree.

Six compiler bodies, 21 disjoint FDEs. Check 105 wrong-width comparisons
and a one-bit change at each byte. Of 3564 bytes, 3417 agree raw and all
3396 outside 42 fields agree. Count each target interval once.

From the repository root with Capstone and the pinned index

    a=research/work-items/RE-010-i3919-wide-seq
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_wide_seq_115
    python3 tools/byte_window_overlaps.py

Initial generation used verify.py --emit followed by make catalogue.
The replay strips build-specific Rust symbol suffixes and records the copy width alongside each symbol. Code and field locations are unchanged.
