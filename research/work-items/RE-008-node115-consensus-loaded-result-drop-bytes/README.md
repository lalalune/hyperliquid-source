RE-008 node 115 consensus: drops of Result<Option<Vec<Loaded>>, anyhow::Error> 0x5b0ef30 and Result<Option<Vec<Loaded>>, E> 0x57d99a0, drop of Result<Vec<Committed>, E2> 0x5a41b30, drop of Result<Vec<Split>, NodeError> 0x5a456b0 (relocation-qualified, 546 B)
=====================================================================================================================

Lane: consensus approach B (issue 3926). Four complete .text FDEs, 0x5b0ef30..0x5b0efab, 0x57d99a0..0x57d9a34 (first follow-up), 0x5a41b30..0x5a41bda
(second follow-up) and 0x5a456b0..0x5a45719 (third follow-up), newly registered in research/byte-windows.json as
node115-fp-re008-loaded-result-drop-5b0ef30, -57d99a0, -5a41b30 and -5a456b0. No registered window, inline or in any research/byte-windows/*.json shard, overlapped any
of them before registration; overlaps.py output in offline.log is empty.

Result
------
| target | extent | bytes | non-relocation bytes equal | relocation bytes |
|---|---|---|---|---|
| 0x5b0ef30 | 0x5b0ef30..0x5b0efab | 123 | 107/107 | 16 (2 PLT32, 2 GOTPCREL) |
| 0x57d99a0 | 0x57d99a0..0x57d9a34 | 148 | 128/128 | 20 (3 PLT32, 2 GOTPCREL) |
| 0x5a41b30 | 0x5a41b30..0x5a41bda | 170 | 150/150 | 20 (2 PLT32, 3 GOTPCREL) |
| 0x5a456b0 | 0x5a456b0..0x5a45719 | 105 | 85/85 | 20 (3 PLT32, 2 GOTPCREL) |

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
* 0x5a41b30: read the tag byte at +0. Tag 0x2e is Ok: call <Vec<Committed> as Drop>::drop 0x5b4db60 (batch 16,
  Committed is 432 = 0x1b0 bytes) and free capacity * 0x1b0 bytes at +0x10. Tag 0x10 frees two byte buffers
  (capacity +8 / pointer +0x10, then +0x20 / +0x28), tags 0x13 and 0x20 free one at +8 / +0x10, the rest own
  nothing. Two direct callers, 0x59f956a and 0x59f9601, both in FDE 0x59f73d0.
* 0x5a456b0: compare the tag byte at +0 with 0x44. Not equal: tail-jump to drop_in_place<NodeError> 0x5a4b050
  (213 B, registered by RE-012-node115-node-error-release). Equal is Ok: call <Vec<Split> as Drop>::drop 0x5b4c550
  (registered by RE-008-node115-consensus-identity-batch-17; Split is two Arcs, 16 bytes) on the Vec at +8 and
  free capacity * 0x10 bytes at +0x10 through sdallocx with flags 0. Landing pad: free the buffer and resume.
  One direct caller, 0x5a84934 in FDE 0x5a82670, which has no consensus Location of its own and no direct
  caller (rebuild.py --attribution in offline.log).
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
* 0x5a41b30 is a Result whose Err side has a one-byte tag and at least 46 variants (Ok takes tag 0x2e). Stand-in
  Eg = { V0(u8), V1([u64; 6]), V2..V15, V16(String, String), V17, V18, V19(String), V20..V31, V32(String),
  V33..V45 }; V1 only forces a tagged layout. The Ok test stays separate from the three-case error chain only
  when drop_in_place<Eg> also has a user of its own (one::<Eg>); without it LLVM folds all four cases into one
  jump table.
* 0x5a456b0 is a Result whose Err side is NodeError with the layout of RE-012-node115-gossip-error-ownership
  error.rs (copied unchanged to error/src/lib.rs): that layout alone puts Ok at the niche tag 0x44 and the Vec at
  +8, which the target reads. The value is decoded client-block pairs (RE-001-node115-clientblocks-decode-ownership
  describes 0x5b4c550 on that path); the names are not proven here.
* drop_in_place<NodeError> stays out of line here because messages carries the RE-012 probe.rs glue statics
  (NODE_ERROR_GLUE, CONSENSUS_ERROR_GLUE, STRING_GLUE). Exploratory harness builds (not logged in this packet, so
  not evidence) inlined it without the statics and, with them at messages codegen-units 1, called the slice drop
  drop_in_place<[Split]> instead of <Vec<Split> as Drop>::drop. The committed build is messages codegen-units 5.
* drop_in_place<std::io::Error> stays out of line only with a second user in the crate (one::<std::io::Error>);
  with a single caller it is inlined and the body grows to 311 bytes.
* The out-of-line Vec::drop call with an inline free reproduces only when the types and their users live in
  an upstream crate and the global allocator in the downstream crate, as in batch 16. An earlier single-crate
  harness either tail-jumped to drop_in_place<Vec<T>> or inlined the element loop.

Source
------
messages/src/lib.rs is RE-008-node115-consensus-identity-batch-16/source/messages.rs with five added users,
one::<Result<Option<Vec<Loaded>>, anyhow::Error>>, one::<Result<Option<Vec<Loaded>>, Ee>>, one::<std::io::Error>,
one::<Result<Vec<Committed>, Eg>> and one::<Eg>, and the Ee and Eg stand-in enums; the third follow-up adds
one::<Result<Vec<Split>, error::NodeError>>, one::<error::NodeError> and the three glue statics of
RE-012-node115-node-error-release probe.rs. error/src/lib.rs is RE-012-node115-gossip-error-ownership/error.rs unchanged. src/main.rs is that packet node.rs with
extern crate tikv_jemallocator and a bin main. anyhow is the vendored 1.0.86 copy in src/node115-base/vendor, the version the other node115 packets use.

Unknowns
--------
* What the caller does with the value, and the real names of Loaded and its fields.
* Who calls FDE 0x5a82670 (no direct call; likely a vtable or function-pointer use) and the real name of Split.

Reproduce from the repository root
----------------------------------
    P=research/work-items/RE-008-node115-consensus-loaded-result-drop-bytes
    (cd $P && sha256sum -c MANIFEST.sha256)
    python3 -B $P/rebuild.py --build
    python3 -B $P/rebuild.py
    python3 -m pytest -q tests/test_node115_consensus_loaded_result_drop_bytes.py
