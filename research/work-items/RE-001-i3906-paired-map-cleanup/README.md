# RE-001 · Two map fields and a shared cleanup prefix

Foundation / rust-alloc, #3906. Static evidence for Linux x86-64 hl-node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

| Prefix | Parent | Small tree | Large tree | Parent LSDA |
|---|---|---|---|---|
| 0x2310210 | 0x2310290 | 0x2474870 | 0x2478c60 | 0x20e3fc |
| 0x5956270 | 0x59562f0 | 0x5246ec0 | 0x5245100 | 0x3da504 |

The 204-byte parents inspect +80 and release a stride-88 allocation or
drop a tree at +88. The LSDA entry 2b 05 b3 01 00 covers the five-byte
tree call at +43. Its landing pad at +179 saves the exception in R14,
moves RBX back to RDI and calls the 117-byte prefix at +185 before
resuming at +193. A second protected range covers cleanup itself.

On normal return the compiler inlines the same prefix. The two vector
capacities at +0 and +24 scale by 16. At +48 zero and 2^63+1 skip
release, 2^63 selects a tree at +56 and other valid capacities scale
by 32. The explicit second function and compiler drop glue coincide.
The verifier checks each prior tree record and all six RIP references.
Local tree code differs even for the same-length large tree. Only the
four complete outer FDEs count. The original element types and the
producer of the extra sentinel remain open.

Rebuild from the repository root with the pinned FDE index, Capstone 5.0.7
and Rust 1.95.0 with x86_64-unknown-linux-gnu installed.

    python3 research/work-items/RE-001-i3906-paired-map-cleanup/verify.py
    python3 -m unittest discover -s tests -p test_paired_map_cleanup_115.py

The unplaced ThinLTO sections match 550/642 raw bytes and 538/538
outside 26 relocation fields. Each single-byte mutation must break
comparison or change a resolved destination. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-7): verify.py now tags the windows whose compiled symbol is core::ptr::drop_in_place glue rust-core (registry rule, RE-002-node115-alloc-owner-corrections-4); the other windows stay rust-alloc. verify.py --emit was rerun: only the shard tags changed; records, bodies and offline.log are byte-identical.
