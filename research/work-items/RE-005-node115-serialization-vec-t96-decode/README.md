RE-005: node #115 decode_vec_with::<T96> (6 FDEs x 687 B reproduced, 1 newly registered)
=====================================================================================

- Target: Linux x86-64 node #115, artifacts/node/115/hl-node,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 (parsed, never executed).
- Component: serialization (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), cargo --release --offline on harness/ (opt-level 3, lto thin,
  overflow-checks, codegen-units 16, tikv-jemallocator 0.6.0), RUSTFLAGS=-Csave-temps.
  harness/bincode_fork/src/lib.rs is RE-005-i3907-serialization-drop-and-vec-decode-wave1/bincode_fork.rs unchanged;
  harness/Cargo.lock is the RE-005-node115-serialization-vec-u8-decode-232bd60 lock with the local crate names updated.

Observations (offline.log)
--------------------------
- harness/types96 defines T96([u64; 12]) (96 B, align 8, no drop glue) and an #[inline(never)] Vec<T96>::push host;
  harness/app96 instantiates bincode_fork::decode_vec_with::<T96, DecoderImpl<SliceReader, Configuration>>.
- The compiled decode_vec_with::<T96> is 687 B with 9 relocation fields (36 B). Exactly six 687-B FDEs in #115 equal
  it outside those fields: 0x232be90, 0x232c5f0, 0x232d270, 0x5825bb0, 0x5825e60, 0x5826110. Each is
  relocation-qualified: 651/651 non-relocation bytes equal (652 or 659 raw-equal).
- Relocation destinations at #115: +35 decode_slice_len's u64 read -> 0x2cd7ac0 (first three) or 0x5821250 (last
  three), both already registered <u64 as Decode>::decode windows; GOT malloc 0x64df480, sdallocx 0x64df4a0,
  raw_vec handle_error 0x64df498, panic_const_sub_overflow 0x64df848; RawVec::grow_one GOT slots 0x64e4fd8, 0x64e4ff0,
  0x64e5010 (each used once in each group); panic Location 0x642e2a0 (first three) or 0x64b0ff0 (last three);
  _Unwind_Resume PLT 0x63f0a50. Without the separate types96 push host, grow_one is a direct call instead of a GOT
  call (scratch build, unlogged).
- None of the six was in research/byte-windows before this packet. Five of them (0x232be90, 0x232c5f0, 0x232d270,
  0x5825bb0, 0x5826110) are already staged, not registered, by RE-005-i3929-serialization-vec-decode with the same
  size-96 align-8 layout; this packet does not register those five and gives them no credit. The sixth copy,
  0x5825e60, is not listed in that packet; it is the only window registered here, as node115-fp-re005-vec-t96-5825e60
  (relocations recorded at records.json records[4]).

Inferences
----------
- Three distinct grow_one instances, each reached from one copy in each address group, are consistent with three
  96-byte align-8 element types without drop glue, each instantiated in two codegen units. The element types are
  unknown; T96([u64; 12]) is only a layout stand-in (the generic body does not depend on the field types beyond size,
  alignment and drop glue).

Files
-----
- rebuild.py: --check, --rebuild, --write. bodies.bin: unlinked compiled body (shared by the six records).
  records.json: per-window relocations, destinations and comparison counts. offline.log: raw output of --rebuild and --check.
