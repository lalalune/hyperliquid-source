RE-008 node #115 consensus: further QcError drop glue copies 0x5a4da30, 0x2dfa490 and 0x56365d0 (relocation-qualified, 3 x 101 B)
=====================================================================================================================

Lane: consensus approach B (issue 3926). Three complete .text FDEs, newly registered as
`node115-fp-re008-qc-error-drop-5a4da30` (79b079294) and `node115-fp-re008-qc-error-drop-2dfa490`
(first addendum) and `node115-fp-re008-qc-error-drop-56365d0` (second addendum) in research/byte-windows.json;
no existing window overlapped any of them. 0x56365d0 is the copy that RE-012-node115-node-error-release
reports as matching outside its relocation fields and leaves to the consensus lane. No other window
is claimed. 0x2dfa490 was found by scanning unregistered same-length FDEs against the registered
consensus sources (relocation-masked); the scan is not part of this packet, the rebuild below is.

Result
------

The source of [RE-008-node115-consensus-qc-error-drop-bytes](../RE-008-node115-consensus-qc-error-drop-bytes/README.md)
(copied unchanged: src/main.rs, Cargo.toml, Cargo.lock) built with codegen-units=16 (rustc 1.95.0,
lto=thin, overflow-checks, tikv-jemallocator 0.6.0) gives a 101-byte `drop_in_place::<QcError>`
that matches two further #115 copies, 0x5a4da30..0x5a4da95 and 0x2dfa490..0x2dfa4f5. In both, all 93
non-relocation bytes are equal; the 8 relocation bytes are two GOTPCREL fields (+57, +89) that
relocate to `_rjem_sdallocx` in the rebuild and point at GOT slot 0x64df4a0 (on-disk 0,
R_X86_64_RELATIVE addend 0x635de30) in #115. Raw-equal bytes: 95 (0x5a4da30) and 93 (0x2dfa490).
The codegen-units=1 control gives the 92-byte body that matches the first copy 0x59539d0, not
this one. Numbers: offline.log, records.json.

Observations (static reads of artifacts/node/115/hl-node only)
-------------------------------------------------------------

* .eh_frame FDEs 0x5a4da30..0x5a4da95 and 0x2dfa490..0x2dfa4f5, no LSDA. Same tags and field offsets as 0x59539d0
  (0x10: buffers at +8 and +0x20; 0x13 and 0x20: buffer at +8), different block order and a
  shared tail that indexes the second buffer by a register offset (8 or 0x20).
* 0x2dfa490: 21 direct calls from 7 FDEs; 5 are consensus-closure FDEs with Locations
  0x2e098e0 (mempool.rs 358/909, signature_tracker.rs 58), 0x2e19920 (timer.rs 23),
  0x2e1a120 (mempool.rs 338), 0x2e1b6b0 (state.rs 123), 0x2e1da10 (mempool.rs 809); 0x2e07a00 and
  0x2e1f9b0 have no consensus Location of their own.
* 0x56365d0..0x5636635 (second addendum): 93/93 non-relocation bytes equal, 95 raw-equal; the same two
  GOTPCREL fields (+57, +89) to slot 0x64df4a0. Its disassembly differs from 0x5a4da30 only in branch
  targets and GOT displacements. 6 direct calls from 5 FDEs: 0x544b280, 0x54517c0, 0x54532c0 (twice), 0x564c120
  and 0x564c4b0; none of these five references a Location string of its
  own (print_caller_locations.py, output in offline.log), so the consensus attribution rests on the drop-glue layout, not on callers.
* 0x5a4da30: 11 direct calls from 7 FDEs: 0x59f73d0 (Locations network.rs 206/207/215, rpc.rs 244/263),
  0x5a79730 (rpc.rs 197/218/230, server.rs 481), and 0x59defb0, 0x59e4d50, 0x59e6a90, 0x5a81650,
  0x5a82670 (no consensus Location of their own in RE-008-node115-consensus-closure).

Inferences
----------

* #115 contains at least four non-merged copies of this drop glue (0x59539d0, 0x5a4da30,
  0x2dfa490, 0x56365d0) from different codegen units. With this source, codegen-units=1 reproduces one partition and codegen-units=16 the other;
  this does not show which setting the node used.
* The same tags and payload offsets are dropped from mempool.rs, timer.rs, state.rs,
  signature_tracker.rs, network.rs and rpc.rs/server.rs paths as well as the QC check of types.rs.
  This is consistent with one consensus-wide error enum, but identical drop glue only shows an
  identical layout of the owning variants, not the same Rust type.

Unknowns
--------

* The real variant names and non-owning payloads (as in the first packet).
* The names and sources of the caller FDEs without a consensus Location, including all five callers of 0x56365d0.

Reproduce
---------

    python3 -B research/work-items/RE-008-node115-consensus-qc-error-drop-cgu16-bytes/rebuild.py --build
    python3 -B -m unittest tests.test_node115_consensus_qc_error_drop_cgu16_bytes

--build runs cargo (offline, locked) twice under work/; nothing captured is executed.
