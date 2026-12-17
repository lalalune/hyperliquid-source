RE-005: node #115 0x232bd60, bincode_fork decode_vec_with::<u8>, relocation-qualified (295 B, newly registered)
==============================================================================================================

- Target: Linux x86-64 node #115, artifacts/node/115/hl-node,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 (parsed, never executed).
- Window: FDE 0x232bd60..0x232be87 (295 B), not registered before this packet; now registered as
  node115-fp-re005-vec-u8-232bd60 with its 5 relocations recorded.
- Component: serialization (acceptance issue #3907, audit #3929). The identity gate stays false.

Observations (offline.log, records.json)
----------------------------------------
- harness/ is the harness of RE-005-node115-serialization-vec-u8-decode-narrowing with one source change:
  claim_bytes_read takes checked_add through an explicit match instead of ok_or_else (ok_or gave the same
  result in an unlogged scratch run).
- Built with cargo +1.95.0 release (opt-level 3, lto thin, overflow-checks, codegen-units 16, tikv-jemallocator
  0.6.0) plus RUSTC_BOOTSTRAP=1 and RUSTFLAGS=-Zmir-opt-level=1, the decode_vec_with::<u8> instance is 295 B and
  equals 0x232bd60 in all 275/275 non-relocation bytes (276/295 raw-equal), 5 relocations / 20 B.
- The node relocation fields point at 0x2cd7ac0 (u64::decode, already registered; the compiled relocation names
  u64::decode too) and GOT slots 0x64df498 (handle_error), 0x64df598 (calloc), 0x64df4a0 (sdallocx), 0x64df508 (memcpy).

Credit status: conditioned on a comparison flag
-----------------------------------------------
- The 295 B are relocation-qualified only with -Zmir-opt-level=1 (RUSTC_BOOTSTRAP=1), which is not part of the
  recorded #115 build configuration. The registry window carries toolchain_condition for that reason. Read the
  match as "this source plus that flag gives these bytes", not as proof that this source, built the way #115 was
  built, gives them.

Inferences and unknowns
-----------------------
- -Zmir-opt-level=1 is a comparison flag, not a claim about the original build. RE-008-node115-consensus-blob-reader
  needed the same flag for the sibling copy 0x5824b60, which RE-005-node115-serialization-vec-u8-decode-5824b60
  reproduces without it. Why one source and two MIR levels fit the two copies is unknown.
- Inference: the fast-path shape (claim, InvalidBytesLength pre-check, vec![0u8; len], read) and the
  claim_bytes_read form are reconstructed from the binary; the fork real source is not available.
- Relocations are recorded, not independently placed.

Reproduce
---------
    python3 research/work-items/RE-005-node115-serialization-vec-u8-decode-232bd60/rebuild.py --check
    python3 research/work-items/RE-005-node115-serialization-vec-u8-decode-232bd60/rebuild.py --rebuild
    python3 -m unittest tests/test_serialization_vec_u8_decode_232bd60_115.py
