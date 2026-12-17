RE-005: node #115 0x2e37230, Decode of a struct {32-byte key, Arc<Vec<u8>>} (1 FDE, 268/268 non-relocation bytes)
===================================================================================================================

- Target: Linux x86-64 node #115, artifacts/node/115/hl-node,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 (parsed, never executed).
- Component: serialization (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14) via cargo --release --offline on harness/ (opt-level 3,
  lto thin, overflow-checks, codegen-units 16, tikv-jemallocator 0.6.0), RUSTFLAGS
  -Csave-temps -Cno-vectorize-slp -Csymbol-mangling-version=v0. harness/bincode_fork, Cargo.toml and Cargo.lock
  are copied unchanged from RE-005-node115-serialization-vec-u8-decode-232bd60/harness; only app/src/main.rs is new.

Observations (offline.log)
--------------------------
- harness/app/src/main.rs: K([u8; 32]) decoded by Ok(K(Decode::decode(d)?)); #[repr(C)] struct S { key: K,
  data: Arc<Vec<u8>> } with an #[inline(never)] Decode impl Ok(S { key: Decode::decode(d)?, data: Decode::decode(d)? }),
  instantiated for DecoderImpl<SliceReader, Configuration>.
- The compiled S::decode (app CGU object) is 296 B, the #115 FDE extent of 0x2e37230. All 268 non-relocation
  bytes are equal; 268 bytes are raw-equal. Seven 4-byte relocation fields (28 B) resolve at #115 to:
  +24 call decode_u8_array::<32> -> 0x2cd7ca0 (registered node115-fp-w6-serialization-2cd7ca0);
  +88 lea <u8 as Decode>::decode (callback for decode_vec_with) -> 0x232b1b0 (registered node115-fp-re005-codec-232b1b0);
  +101 call decode_vec_with::<u8> -> 0x232bd60 (registered node115-fp-re005-vec-u8-232bd60);
  +136 GOT malloc -> 0x64df480; +260 GOT handle_alloc_error -> 0x64df490; +284 GOT sdallocx -> 0x64df4a0;
  +292 _Unwind_Resume -> PLT 0x63f0a50. The GOT and PLT destinations are the slots that
  RE-008-node115-consensus-attachment-reader resolved for its same-shape FDE 0x4e04e90.
- 0x2e37230 was not in research/byte-windows before this packet; it is newly registered as
  node115-fp-re005-key32-arc-vec-2e37230 with the seven relocations recorded (records.json).

Negatives (scratch builds, not scripted; unlogged)
--------------------------------------------------
- Without -Cno-vectorize-slp the normalized instruction diff is 2 lines (one load in the vector-error path is
  scheduled one instruction later); -Zmir-opt-level, codegen-units 1/256, lto fat/off did not remove it.
- Without #[repr(C)] the Arc is placed at offset 0 (22-line diff); without the K newtype the frame is smaller
  (46 lines); two newtype layers give 8 lines.

Inferences
----------
- #115 0x4e04e90 (registered by RE-008 as the consensus attachment row) has 268/296 bytes equal to 0x2e37230 at the
  same offsets (scratch comparison, unlogged); its calls go to 0x5821430, 0x5b56950 and 0x5824b60. This packet only covers 0x2e37230; the same source
  shape is consistent with both being instances of one generic or of two identical-layout types in different crates.
- The real type and field names are unknown.

Files
-----
- rebuild.py: --check, --rebuild, --write. bodies.bin: unlinked compiled body. records.json: relocations,
  destinations and comparison counts. offline.log: raw output of --rebuild and --check.
