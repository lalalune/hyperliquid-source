RE-008 node 115 consensus: drops of Result<Option<Vec<Loaded>>, anyhow::Error> 0x5b0ef30 and Result<Option<Vec<Loaded>>, E> 0x57d99a0 (relocation-qualified, 271 B)
=====================================================================================================================

Lane: consensus approach B (issue 3926). Two complete .text FDEs, 0x5b0ef30..0x5b0efab and, first follow-up, 0x57d99a0..0x57d9a34, newly registered
in research/byte-windows.json as node115-fp-re008-loaded-result-drop-5b0ef30 and -57d99a0. No registered window,
inline or in any research/byte-windows/*.json shard, overlapped either before registration; overlaps.py output in offline.log is empty.

Result
------
| target | extent | bytes | non-relocation bytes equal | relocation bytes |
|---|---|---|---|---|
| 0x5b0ef30 | 0x5b0ef30..0x5b0efab | 123 | 107/107 | 16 (2 PLT32, 2 GOTPCREL) |
| 0x57d99a0 | 0x57d99a0..0x57d9a34 | 148 | 128/128 | 20 (3 PLT32, 2 GOTPCREL) |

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
* 0x57d99a0: read the tag byte at +0. Tag 0x12 is Ok: the capacity at +8 is the Option niche (MIN is None);
  otherwise call 0x5b50990 and free capacity * 0x190 bytes at +0x10. Tags below 0xf and tag 0x10 own nothing,
  tag 0xf tail-jumps to drop_in_place<std::io::Error> 0x57e1970 for the word at +0x10, any other tag frees a byte
  buffer (capacity +8, pointer +0x10). One direct caller, 0x5860f17 in FDE 0x5860e10, which has no consensus Location
  reference; its only direct caller is 0x59f8f34 in FDE 0x59f73d0 (consensus/network.rs, rpc.rs), see offline.log.
* 0x5b0ef30: one direct caller, 0x59f93c9 in FDE 0x59f73d0, which references consensus/network.rs 206, 207, 215
  and consensus/rpc.rs 244, 263 (rebuild.py --attribution in offline.log).

Inferences
----------
* The value is a Result whose Ok side is Option<Vec<Loaded>> and whose Err side is anyhow::Error: the
  niche values and the inlined vtable-slot drop fit that type exactly. The Loaded layout is the batch-16
  stand-in; this packet does not prove its field names.
* 0x57d99a0 is a Result whose Err side is an error enum with a one-byte tag and at least 18 variants; Ok takes
  the first free tag value 0x12. The stand-in Ee = { V0(u8), V1..V14, V15(u64, io::Error), V16([u64; 3]),
  V17(String) } fixes only what the drop reads: V0(u8) keeps the tag one byte wide, V16 forces a tagged
  layout instead of a niche in the String. The real error type and its other payloads are unknown.
* drop_in_place<std::io::Error> stays out of line only with a second user in the crate (one::<std::io::Error>);
  with a single caller it is inlined and the body grows to 311 bytes.
* The out-of-line Vec::drop call with an inline free reproduces only when the types and their users live in
  an upstream crate and the global allocator in the downstream crate, as in batch 16. An earlier single-crate
  harness either tail-jumped to drop_in_place<Vec<T>> or inlined the element loop.

Source
------
messages/src/lib.rs is RE-008-node115-consensus-identity-batch-16/source/messages.rs with three added users,
one::<Result<Option<Vec<Loaded>>, anyhow::Error>>, one::<Result<Option<Vec<Loaded>>, Ee>> and
one::<std::io::Error>, and the Ee stand-in enum. src/main.rs is that packet node.rs with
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
