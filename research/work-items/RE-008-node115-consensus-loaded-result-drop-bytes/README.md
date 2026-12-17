RE-008 node 115 consensus: drop of Result<Option<Vec<Loaded>>, anyhow::Error> 0x5b0ef30 (relocation-qualified, 123 B)
=====================================================================================================================

Lane: consensus approach B (issue 3926). One complete .text FDE, 0x5b0ef30..0x5b0efab, newly registered in
research/byte-windows.json as node115-fp-re008-loaded-result-drop-5b0ef30. No registered window, inline or in
any research/byte-windows/*.json shard, overlapped it before registration; overlaps.py output in offline.log is empty.

Result
------
| target | extent | bytes | non-relocation bytes equal | relocation bytes |
|---|---|---|---|---|
| 0x5b0ef30 | 0x5b0ef30..0x5b0efab | 123 | 107/107 | 16 (2 PLT32, 2 GOTPCREL) |

Controls: node codegen-units 1 and 16, messages crate kept at 5, both reproduce the same body. Drop glue of
this kind does not depend on the codegen-unit count, so the controls are not discriminating.

Observations
------------
* Read the capacity word at +0. Values MIN and MIN+1 are the niches: MIN is Ok(None) and returns; MIN+1
  is Err and tail-jumps through the first vtable slot of the anyhow error object at +8, the inlined
  anyhow::Error drop. Any other value is Ok(Some(vec)): call 0x5b50990, then free capacity * 0x190 bytes
  at +8 through GOT slot 0x64df4a0, which is R_X86_64_RELATIVE 0x635de30, sdallocx, with flags 0.
  Landing pad: free the buffer and resume.
* 0x5b50990 is <Vec<Loaded> as Drop>::drop, matched and registered by
  RE-008-node115-consensus-identity-batch-16 (node115-fp-consensus-5b50990); Loaded is 400 = 0x190 bytes there.
* One direct caller, 0x59f93c9 in FDE 0x59f73d0, which references consensus/network.rs 206, 207, 215
  and consensus/rpc.rs 244, 263 (rebuild.py --attribution in offline.log).

Inferences
----------
* The value is a Result whose Ok side is Option<Vec<Loaded>> and whose Err side is anyhow::Error: the
  niche values and the inlined vtable-slot drop fit that type exactly. The Loaded layout is the batch-16
  stand-in; this packet does not prove its field names.
* The out-of-line Vec::drop call with an inline free reproduces only when the types and their users live in
  an upstream crate and the global allocator in the downstream crate, as in batch 16. An earlier single-crate
  harness either tail-jumped to drop_in_place<Vec<T>> or inlined the element loop.

Source
------
messages/src/lib.rs is RE-008-node115-consensus-identity-batch-16/source/messages.rs with one added user,
one::<Result<Option<Vec<Loaded>>, anyhow::Error>>. src/main.rs is that packet node.rs with
extern crate tikv_jemallocator and a bin main. anyhow 1.0.105 is the real crate.

Unknowns
--------
* What the caller does with the value, and the real names of Loaded and its fields.

Reproduce from the repository root
----------------------------------
    P=research/work-items/RE-008-node115-consensus-loaded-result-drop-bytes
    (cd $P && sha256sum -c MANIFEST.sha256)
    python3 -B $P/rebuild.py --build
    python3 -B $P/rebuild.py
    python3 -m pytest -q tests/test_node115_consensus_loaded_result_drop_bytes.py
