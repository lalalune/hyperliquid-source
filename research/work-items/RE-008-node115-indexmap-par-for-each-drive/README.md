# RE-008 / #3926 · Node #115 rayon Map::drive_unindexed twins for IndexMap par_iter().for_each (0x5b5bc90, 0x5b5bde0; 325 B each)

Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the
captured binary is read, never run. The harness is a staticlib that is built and never run.

## Observations (verify.py output in offline.log)

- 0x5b5bc90..0x5b5bdd5 and 0x5b5bde0..0x5b5bf25 are complete .eh_frame FDEs (325 B each). Each has one
  direct caller (0x58e89f9 and 0x58e7549). The residual ledger attributes both to consensus, by
  neighbour inference. Before this packet neither was registered.
- One cargo build of harness/ (rustc 1.95.0, rayon 1.10.0, rayon-core 1.12.1, indexmap 2.10.0 with
  the rayon feature, staticlib, release, lto = thin, codegen-units = 7, overflow checks) gives a
  325-byte <rayon::iter::Map<I, F> as ParallelIterator>::drive_unindexed. Its 309 non-relocation bytes
  equal both targets. A second build gives the same body.
- The four relocation fields are decoded from each target's own bytes:
  - +0x22: call 0x5bbd780, registered as FnOnce::call_once (the thread-local worker lookup);
  - +0x38: GOT 0x64e4e70, R_X86_64_RELATIVE to 0x5bbc210, registered as rayon_core global_registry;
  - +0xf8: call 0x59ef3e0 / 0x59ef5f0, complete FDEs, registered by the i3929 census. The candidate symbol
    there is rayon_core::registry::in_worker;
  - +0x12b: call 0x5943160 / 0x5943850, complete FDEs, unregistered. The candidate symbol there is
    <&F as FnMut>::call_mut, with the user closure inlined.
  With these values written in, the linked prediction equals the target bytes for both windows.
  Flipping any single bit fails unless it falls in one of the 4 relocation fields (325 controls per window).
- The two targets differ only in the +0xf8 and +0x12b destinations, so one candidate body serves both.

## Result

2 new consensus windows, 650 bytes, relocation-qualified and linked-equal. overlaps.py printed
nothing before registration.

## Model and inferences (not proven by bytes)

- Signature (entries ptr, entries len, &op): the out-of-line function is rayon's Map::drive_unindexed
  over slice::Iter<indexmap::Bucket<K, V>> mapped with Bucket::refs, called from indexmap's
  ParIter::drive_unindexed. ParallelIterator::for_each and the indexmap forwarder are inlined into the
  caller. The slice producer, bridge, bridge::Callback and the first level of
  bridge_producer_consumer::helper are inlined into it. The address of the Bucket::refs zero-sized
  map_op is the stack slot rsp+0x28.
- The caller passes a pointer to a one-word closure {&Self}. In the callee 0x5943160 the IndexMap entries
  are at Self+0 and a Vec of 0x110-byte slots is at Self+0x80. K and V are modelled as u64 and usize.
  The real Self, K, V and closure body are not identified.
- The harness lib.rs is a stand-in. go() is a large caller, the closure has 40 extern-call branches,
  and three filler modules pad0..pad2 (10, 20 and 30 extern calls) exist only to steer rustc's CGU
  merging. With them, the rayon map/slice/plumbing monomorphs share one CGU. That CGU holds neither
  indexmap's ParIter::for_each nor the user closure, which is the code placement the target shows.
  The filler and the CGU count were found by search (cgu-search.log: 16 of 448 configurations
  co-locate the CGUs). They model the real crate's CGU partitioning, which is not known.
- Not logged in this packet (scratch exploration only): without that placement, the builds give a different shape: the call shim is inlined into the fold loop, the
  closure is passed by value, or Callback/helper stay out of line.

## Reproduce

python3 -B research/work-items/RE-008-node115-indexmap-par-for-each-drive/verify.py
(needs cargo/rustc 1.95.0 and the crates in Cargo.lock in the local cargo cache; --offline --locked)
