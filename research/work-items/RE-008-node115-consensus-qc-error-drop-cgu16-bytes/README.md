RE-008 node #115 consensus: second QcError drop glue copy 0x5a4da30 (relocation-qualified, 101 B)
==================================================================================================

Lane: consensus approach B (issue 3926). One complete .text FDE, newly registered as
`node115-fp-re008-qc-error-drop-5a4da30` in research/byte-windows.json (no existing window overlaps
it). No other window is claimed.

Result
------

The source of [RE-008-node115-consensus-qc-error-drop-bytes](../RE-008-node115-consensus-qc-error-drop-bytes/README.md)
(copied unchanged: src/main.rs, Cargo.toml, Cargo.lock) built with codegen-units=16 (rustc 1.95.0,
lto=thin, overflow-checks, tikv-jemallocator 0.6.0) gives a 101-byte `drop_in_place::<QcError>`
that matches the second #115 copy 0x5a4da30..0x5a4da95. All 93 non-relocation bytes are equal; the
8 differing bytes are two GOTPCREL fields (+57, +89) that relocate to `_rjem_sdallocx` in the
rebuild and point at GOT slot 0x64df4a0 (on-disk 0, R_X86_64_RELATIVE addend 0x635de30) in #115.
The codegen-units=1 control gives the 92-byte body that matches the first copy 0x59539d0, not
this one. Numbers: offline.log, records.json.

Observations (static reads of artifacts/node/115/hl-node only)
-------------------------------------------------------------

* .eh_frame FDE 0x5a4da30..0x5a4da95, no LSDA. Same tags and field offsets as 0x59539d0
  (0x10: buffers at +8 and +0x20; 0x13 and 0x20: buffer at +8), different block order and a
  shared tail that indexes the second buffer by a register offset (8 or 0x20).
* 11 direct calls from 7 FDEs: 0x59f73d0 (Locations network.rs 206/207/215, rpc.rs 244/263),
  0x5a79730 (rpc.rs 197/218/230, server.rs 481), and 0x59defb0, 0x59e4d50, 0x59e6a90, 0x5a81650,
  0x5a82670 (no consensus Location of their own in RE-008-node115-consensus-closure).

Inferences
----------

* #115 contains two non-merged copies of drop_in_place<QcError> that come from different codegen
  units. With this source, codegen-units=1 reproduces one partition and codegen-units=16 the other;
  this does not show which setting the node used.
* QcError values are dropped in the network.rs and rpc.rs/server.rs paths as well as in the QC check
  of types.rs, so the error type is shared across those modules.

Unknowns
--------

* The real variant names and non-owning payloads (as in the first packet).
* The names and sources of the five caller FDEs without a consensus Location.

Reproduce
---------

    python3 -B research/work-items/RE-008-node115-consensus-qc-error-drop-cgu16-bytes/rebuild.py --build
    python3 -B -m unittest tests.test_node115_consensus_qc_error_drop_cgu16_bytes

--build runs cargo (offline, locked) twice under work/; nothing captured is executed.
