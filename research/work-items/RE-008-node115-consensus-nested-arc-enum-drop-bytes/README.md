RE-008 node 115 consensus: nested struct with Arc enum drop glue 0x5a41a80 (relocation-qualified, 124 B)
=========================================================================================================

Lane: consensus approach B (issue 3926). One complete .text FDE, 0x5a41a80..0x5a41afc, newly
registered as `node115-fp-re008-nested-arc-enum-drop-5a41a80` in research/byte-windows.json. No
registered window (inline or in any research/byte-windows/*.json shard) overlapped this extent
before registration (overlaps.py output in offline.log is empty). No other window is claimed.

Result
------

src/main.rs (rustc 1.95.0 stable, lto=thin, overflow-checks, codegen-units=1, tikv-jemallocator
0.6.0, upstream path crate up/ owning the Arc payload types) rebuilds the drop glue of
Outer = { f: F, inner: Inner = { e: E, g: G } }, E = A(Arc of W) | B(Arc of V), at the exact
target extent:

| target | extent | bytes | non-relocation equal | relocation bytes |
|---|---|---|---|---|
| 0x5a41a80 | 0x5a41a80..0x5a41afc | 124 | 88/88 | 36 (4 GOTPCREL, 5 PLT32) |

Relocation fields: direct calls to the F drop (target 0x5a5b3b0), the G drop (0x5a52490, also the
tail jmp), the Inner drop on the unwind path (0x5a423a0) and _Unwind_Resume (0x63f0a50); GOT calls
to the two Arc::drop_slow functions (slots 0x64dfdc8 and 0x64dfdb8, R_X86_64_RELATIVE 0x5ce8da0 and
0x5ce86d0) and two panic_in_cleanup calls (slot 0x64df4c0). The FDE has an LSDA; the LSDA bytes
are not compared.

Controls: codegen-units=4 and 16 give the same relocation-qualified bytes, so this unit does not
discriminate the codegen-unit setting.

Observations (static reads of artifacts/node/115/hl-node only)
-------------------------------------------------------------

* Drop order: the field at +0x70 (call 0x5a5b3b0), then a byte tag at +0 choosing one of two Arc
  drop_slow slots for the pointer at +8, then the field at +0x10 (tail jmp 0x5a52490).
* If the +0x70 drop unwinds, the landing pad calls 0x5a423a0 with the base address; the G drop on
  the unwind path has its own landing pad. There are two panic_in_cleanup calls.
* Five call sites in four FDEs; FDE 0x5a77350 references consensus/server.rs (653, 690)
  (RE-008-node115-consensus-closure records.json). The other three FDEs reference no consensus
  Location records.

Inferences
----------

* The value is a struct whose first-dropped field F sits at +0x70 and whose second field is itself
  a struct (dropped by one call on the unwind path) holding a u8-tagged two-variant Arc enum and a
  0x60-byte field G. The F and G types here (collections) are placeholders sized to the offsets.

Unknowns
--------

* The real types, including what 0x5a5b3b0, 0x5a52490 and 0x5a423a0 drop (not compared here), and
  the owning expressions at server.rs 653/690.

Reproduce
---------

    python3 -B research/work-items/RE-008-node115-consensus-nested-arc-enum-drop-bytes/rebuild.py --build
    python3 -B research/work-items/RE-008-node115-consensus-nested-arc-enum-drop-bytes/rebuild.py
    python3 -B research/work-items/RE-008-node115-consensus-nested-arc-enum-drop-bytes/rebuild.py --attribution
    python3 -B -m unittest tests.test_node115_consensus_nested_arc_enum_drop_bytes

--build runs cargo offline and locked (needs tikv-jemallocator 0.6.0 in the local registry);
without it the committed rebuilt.hex is recompared against the target. No captured binary is
executed.
