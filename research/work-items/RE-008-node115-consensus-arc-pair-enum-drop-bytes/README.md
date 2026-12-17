RE-008 node 115 consensus: Arc pair drop 0x5a51340 and enum-over-pair drop 0x5a516f0 (relocation-qualified, 229 B)
====================================================================================================================

Lane: consensus approach B (issue 3926). Two complete .text FDEs, 0x5a51340..0x5a513a1 and
0x5a516f0..0x5a51774, newly registered as `node115-fp-re008-arc-pair-drop-5a51340` and
`node115-fp-re008-arc-pair-enum-drop-5a516f0` in research/byte-windows.json. No registered window
(inline or in any research/byte-windows/*.json shard) overlapped either extent before registration
(overlaps.py output in offline.log is empty). No other window is claimed.

Result
------

src/main.rs (rustc 1.95.0 stable, lto=thin, overflow-checks, codegen-units=1, tikv-jemallocator
0.6.0, upstream path crate up/ owning the Arc payload types) rebuilds both drop glues at the exact
target extents:

| target | extent | bytes | non-relocation equal | relocation bytes |
|---|---|---|---|---|
| 0x5a51340 | 0x5a51340..0x5a513a1 | 97 | 81/81 | 16 (3 GOTPCREL, 1 PLT32) |
| 0x5a516f0 | 0x5a516f0..0x5a51774 | 132 | 112/112 | 20 (4 GOTPCREL, 1 PLT32) |

Each GOT field resolves to an Arc::drop_slow in the source and to an R_X86_64_RELATIVE GOT slot in
the target (disk value 0): slots 0x64e4f98 (0x5a8d7c0) and 0x64e4fa0 (0x5a8b3e0) in both
functions, plus 0x64e4cb8 (0x5a8e7c0) in the enum drop. The same source drop_slow symbol maps to
the same target slot in both functions. The PLT32 field is the direct call to _Unwind_Resume
(0x63f0a50). Both FDEs have an LSDA; the LSDA bytes are not compared.

Controls: codegen-units=4 and 16 give 103 B and 138 B (one more panic_in_cleanup call each) and
do not match. In those partitions LLVM does not prove the second payload drop_slow nounwind; with a
single codegen unit it does, and the target has no terminate pad.

Observations (static reads of artifacts/node/115/hl-node only)
-------------------------------------------------------------

* 0x5a51340 drops two Arcs at +0 and +8. The first drop_slow call has a landing pad that still
  drops the second Arc; the cleanup call has no terminate pad, so the second drop_slow does not
  unwind.
* 0x5a516f0 tests [rdi] for zero. Non-zero: the same two Arcs (+0 slot 0x64e4f98, +8 slot
  0x64e4fa0). Zero: one Arc at +8 with a third drop_slow (slot 0x64e4cb8), tail jmp.
* Callers: 0x5a51340 from FDEs 0x5a5d5a0, 0x5a6e1e0 and 0x5a7b2c0; 0x5a516f0 from 0x5a7b2c0 and
  0x5a82670. FDE 0x5a7b2c0 references consensus/server.rs (142, 405, 481); the others reference no
  consensus Location records (RE-008-node115-consensus-closure records.json).

Inferences
----------

* 0x5a51340 is drop glue for a struct of two Arcs whose second payload drop cannot unwind, and
  0x5a516f0 is drop glue for a two-variant enum whose first variant is that struct (the null value
  of its first Arc is the niche) and whose second variant holds a different Arc at +8.
* The payload types W, Y and V in up/ are placeholders: W holds a Box of dyn Any so its drop can
  unwind; Y and V hold atomics.

Unknowns
--------

* The real payload and enum names, and which server.rs expressions own these values.

Reproduce
---------

    python3 -B research/work-items/RE-008-node115-consensus-arc-pair-enum-drop-bytes/rebuild.py --build
    python3 -B research/work-items/RE-008-node115-consensus-arc-pair-enum-drop-bytes/rebuild.py
    python3 -B research/work-items/RE-008-node115-consensus-arc-pair-enum-drop-bytes/rebuild.py --attribution
    python3 -B -m unittest tests.test_node115_consensus_arc_pair_enum_drop_bytes

--build runs cargo offline and locked (needs tikv-jemallocator 0.6.0 in the local registry);
without it the committed rebuilt.hex is recompared against the target. No captured binary is
executed.
