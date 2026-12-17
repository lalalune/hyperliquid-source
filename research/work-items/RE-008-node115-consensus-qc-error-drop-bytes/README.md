RE-008 node #115 consensus: QcError drop glue 0x59539d0 (84/84 non-relocation bytes equal, 92 B relocation-qualified)
=======================================================================================================

Lane: consensus approach B (issue 3926). One complete .text FDE, newly registered as
`node115-fp-re008-qc-error-drop-59539d0` in research/byte-windows.json. No other window is claimed.

Result
------

The rebuilt `core::ptr::drop_in_place::<QcError>` (src/main.rs, rustc 1.95.0, lto=thin,
overflow-checks, codegen-units=1, tikv-jemallocator 0.6.0) has the exact target extent
0x59539d0..0x5953a2c (92 bytes). All 84 non-relocation bytes equal node #115; the 8 differing bytes
are the two GOTPCREL displacement fields (offsets 42 and 69). Both relocate to `_rjem_sdallocx` in the
rebuild; in #115 both point at GOT slot 0x64df4a0, whose on-disk value is 0 and whose only dynamic
relocation is R_X86_64_RELATIVE with addend 0x635de30 (`_rjem_sdallocx`, already registered as a
jemalloc dependency window). Numbers: offline.log, records.json.

Observations (static reads of artifacts/node/115/hl-node only)
-------------------------------------------------------------

* .eh_frame FDE 0x59539d0..0x5953a2c, no LSDA.
* Direct callers: 0x5960000 (the landing pad of the QC check 0x595fd20, node/src/consensus/types.rs,
  packet RE-008-node115-consensus-nested-qc-decision-bytes) and 0x5862cb8 (inside FDE
  0x5862980..0x5862cda, which also tests the same tags 0x2e, 0x10, 0x13, 0x20 inline).
* The body drops owned byte buffers for tags 0x10 (two, capacity at +8 and +0x20), 0x13 and 0x20
  (one each, capacity at +8) and returns for every other tag.

Inferences
----------

* The error type is a one-byte-tag enum whose only heap-owning variants are 0x10 (two String/Vec<u8>
  fields), 0x13 and 0x20 (one each). The 46 variant count and the Ok niche 0x2e come from the QC check
  packet. Names other than the ones the check shows are placeholders.
* codegen-units matters: the same source with codegen-units=16 gives a 101-byte body with a different
  tail merge and case order (control in records.json). This agrees with the codegen-unit partition
  finding in RE-008-node115-btree-encoder-unroll-layout.

Unknowns
--------

* The real variant names and the non-owning payloads; the drop glue does not constrain them.
* Whether codegen-units=1 is the node's setting or only reproduces the node's partition for this unit.
* Field types: String and Vec<u8> give identical bytes here.

Reproduce
---------

    python3 -B research/work-items/RE-008-node115-consensus-qc-error-drop-bytes/rebuild.py --build
    python3 -B -m unittest tests.test_node115_consensus_qc_error_drop_bytes

--build runs cargo (offline, locked) twice under work/; nothing captured is executed.

Correction (review follow-up)
-----------------------------

The commit that added this packet (3ba6fbfded) was titled "matches 92/92 B relocation-qualified".
The evidence shows 84/84 non-relocation bytes equal, 86 raw-equal bytes and 8 relocation bytes; it
does not show 92 equal bytes. The src/main.rs header comment said 45 variants; the enum defines 46
(0x00..=0x2d). offline.log now records a build from a clean CARGO_TARGET_DIR.
