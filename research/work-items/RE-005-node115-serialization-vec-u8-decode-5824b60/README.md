RE-005: node #115 0x5824b60 rebuilt as bincode_fork decode_vec_with::<u8> (independent reproduction, no new credit)
==================================================================================================================

- Target: Linux x86-64 node #115, artifacts/node/115/hl-node,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 (parsed, never executed).
- Window: FDE 0x5824b60..0x5824c59 (249 B). ALREADY REGISTERED as node115-fp-re008-blob-reader-5824b60
  (component consensus, RE-008-node115-consensus-blob-reader). This packet registers nothing and claims no bytes.
- Component question: serialization (issue #3907, audit #3929). The identity gate stays false.

Observations (offline.log, records.json)
----------------------------------------
- Sources: bincode_fork.rs, types_crate.rs and app.rs of RE-005-i3929-serialization-vec-decode with three
  changes (see the file headers): a TypeId u8 fast path in decode_vec_with (claim_container_read,
  InvalidBytesLength when len > Reader::remaining_len, vec![0u8; len], read), Reader::remaining_len, and
  export_vec_with!(u8) in app.rs. Built exactly as that packet builds (rustc 1.95.0, opt-level 3,
  overflow-checks, -C lto=thin, tikv-jemallocator 0.6.0 global allocator, no other flags).
- The u8 instance (the only decode_vec_with instance that calls _rjem_calloc) is 249 B with 4 relocations and
  equals 0x5824b60 in all 233/233 non-relocation bytes (236/249 raw-equal). Its relocation fields in #115 point
  at 0x5821250 (u64::decode copy, already registered) and the GOT slots 0x64df498 (handle_error), 0x64df598
  (calloc) and 0x64df508 (memcpy, GLOB_DAT).
- RE-008 reached the same bytes from a consensus-side reader with MIR opt-level 1, 4 CGUs and SLP off. This
  rebuild needs none of those flags and uses the same toolchain as the 13 matched serialization Vec<T> decoders.

Inferences and unknowns
-----------------------
- Inference: 0x5824b60 is bincode_fork decode_vec_with::<u8> (Vec<u8> decode), i.e. serialization code that a
  consensus type uses. Whether the window should move from consensus to serialization is an ownership
  decision left to review; nothing is changed here.
- The sibling copy 0x232bd60 (295 B, unregistered) differs because u64::decode sits in another CGU there; see
  RE-005-node115-serialization-vec-u8-decode-narrowing (still 3 placement hunks).

Reproduce
---------
    python3 research/work-items/RE-005-node115-serialization-vec-u8-decode-5824b60/rebuild.py --check
    python3 research/work-items/RE-005-node115-serialization-vec-u8-decode-5824b60/rebuild.py --rebuild
    python3 -m unittest tests/test_serialization_vec_u8_decode_5824b60_115.py
