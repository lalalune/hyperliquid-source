# RE-009 · Base state writer: two copies with an inlined value serializer

Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `foundation` (base crate). This packet registers 1,376 new bytes (two windows). It changes no gate.

## Observations (committed output: offline.log, compiled.json)

- `0x50de300` (536 B) and `0x50ddcc0` (840 B) are two more instances of the generic state writer that
  [RE-009-node115-abci-state-writer-copies](../RE-009-node115-abci-state-writer-copies/README.md) rebuilt as
  `fu::write_value<T>` (740 B copies). Here the value serializer is inlined into the writer.
- `0x50de300`: the rmp branch grows an empty Vec through `finish_grow` `0x5963650` and stores `0xc0` (msgpack nil),
  the JSON branch allocates 128 bytes and stores `null`. The probe instance `write_value::<()>` gives a 536 B body:
  488 of 488 non-relocation bytes equal, 12 relocations, every destination equal to the node's.
- `0x50ddcc0`: the rmp branch is a four-way jump table over a one-byte discriminant that calls rmp `write_str`
  `0x57cf860` with `lrch` (4), `vs` (2), `hb` (2), `hbm` (3) in discriminant order 0..3; the JSON branch calls an
  out-of-line serializer `0x56183d0`. The probe instance `write_value::<K>`, K a derived unit enum with variants renamed
  in that order, gives an 840 B body: 740 of 740 non-relocation bytes equal, 25 relocations bound, including the
  jump table case offsets (0x13a, 0x278, 0x248, 0x260 in both), the four strings, the indent and the two savep
  closures `0x50df400` (rmp) and `0x50df4c0` (JSON).
- A census of all FDEs of 536 and 840 bytes finds only these two bodies.
- The only call site of each is in the foundation windows `0x4e4c1f0` and `0x4e4bdb0` (base curl request
  preparation), which load the track_caller Location `base/src/curl.rs:55:13` into rcx before the call.
- Negative controls (one-line changes, same build): K with `vs` declared before `lrch` (the enum writer no longer
  binds), a case-sensitive `e == "rmp"` (bodies of 524 and 825 B, neither binds), and `rmp_serde::to_vec` instead of
  `to_vec_named` (the enum writer no longer binds; the unit writer is unaffected, since nil carries no field names).

## Inferences

- Both callers sit at `base/src/curl.rs:55`, so these two instances are base crate (foundation) code, not abci.
  The 740 B copies of the sibling packet are reached from `l1/src/abci/state.rs` callers.
- `lrch`, `vs`, `hb` and `hbm` are the serde names of K; its Rust variant names are unknown.

## Unknowns and negative results

- `0x56183d0` (394 B), the JSON serializer of K, is not reproduced: the probe keeps `format_escaped_str` out of line
  (two K serializer bodies of 156 B and 103 B at 16 codegen units, see offline.log). It is not registered.
- What curl.rs saves with these instances.

## Reproduce

`python3 research/work-items/RE-009-node115-foundation-state-writer-inline-values/inline.py --out <scratch dir>`
builds the probe with the sibling packet's `build` (rustc 1.95.0, thin LTO, 16 codegen units, pinned Cargo.lock),
then compares, binds and checks the committed `bodies.bin` and `compiled.json` byte for byte (`--write` regenerates
them). `python3 tools/run_tests.py --only tests/test_foundation_state_writer_inline_values_115.py` checks the committed
bodies against the node without building.
