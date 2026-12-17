# RE-005: node 115 0x5821aa0 decode_from_slice::<AbciStreamGreeting> (1159 B), relocation-qualified match

- Target: artifacts/node/115/hl-node, Linux x86-64 node 115,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 (parsed, never executed).
- Component: serialization (acceptance issue 3907, audit 3929). The identity gate stays false.
- Window: .eh_frame FDE 0x5821aa0..0x5821f27 (1159 B), not registered before this packet; now registered as
  node115-fp-re005-abci-greeting-decode-from-slice-5821aa0 with its 23 relocations recorded.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14) via cargo --release --offline on harness/ (opt-level 3,
  lto thin, overflow-checks, codegen-units 16, tikv-jemallocator 0.6.0), RUSTFLAGS
  -Csave-temps -Csymbol-mangling-version=v0. No -Z or comparison flags.
- Harness: Cargo.toml, Cargo.lock and both package manifests are copied unchanged from
  RE-005-node115-serialization-evmkvs-decode-from-slice/harness. bincode_fork/src/lib.rs is that packet's fork
  with three changes: Reader::remaining_len (Some(slice.len()) for SliceReader), decode_byte_vec (length,
  claim_container_read::<u8>, InvalidBytesLength before allocating, vec![0u8; len], read), and
  SliceReader::read without its inline(always) attribute. app/src/main.rs is new.

## Observations (offline.log)

1. The FDE 0x5821aa0..0x5821f27 (1159 B) compiles to 1080 raw-equal bytes and 1067/1067 equal non-relocation
   bytes, with 23 relocations (92 B). --rebuild compares a fresh build with the committed bodies.bin and
   records.json; --check re-compares the committed body with the target.
2. Relocation destinations at 115 (records.json): 0x5821150 (registered u32 decode), 0x5821250 (registered
   u64 decode, 5 calls), 0x57e2a70 (registered node115-rejection-task-57e2a70, called from the landing pad that
   drops the greeting), 0x582b520 (the 128-byte field decoder, not registered), GOT slots 0x64df508 (memcpy),
   0x64df498 (raw_vec handle_error), 0x64df598 (calloc), 0x64df4a0 (sdallocx), 0x64df848
   (panic_const_sub_overflow), 0x64df4c0 (panic_in_cleanup), 0x64b0f20 (panic Location), 0x63f0a50
   (_Unwind_Resume PLT), and data 0x935bfc, 0x936692, 0x4502cf, 0x450980.
3. static_data.py: 0x936692 holds the 18 bytes AbciStreamGreeting; 0x4502d0 holds the qwords 0 and 18 (the
   field at +663 belongs to a shufpd with a trailing imm8, so the reported destination 0x4502cf is one byte
   before the constant addressed); 0x450980 holds u32 words 0, 0, 0, 5 (AllowedEnumVariants::Range, min 0,
   max 5); the six-entry jump table 0x935bfc sends index 0 to the byte-vector arm (0x5821b1c), 1 to the
   three-u64 arm (0x5821b8c) and 2..5 to the arms that set niche tags 1, 2, 3, 4.
4. Negative controls (--negative): codegen-units 1 gives 1161 B and SliceReader::read with inline(always)
   restored gives 1145 B; neither can match the 1159 B FDE.

## Inferences

- The function is bincode_fork::decode_from_slice::<AbciStreamGreeting, Configuration>, with the variant set
  and wire order of src/bincode-fork/src/abci.rs: Kind0 (byte vector, u64, 128-byte field), Kind1 (three
  u64), Kind2..Kind5 unit, else UnexpectedVariant. Result niche tags: Kind1..Kind5 = 0x8000000000000000..4,
  Err = 0x8000000000000005.
- Kind1 is stored at offsets 0x18, 0x8, 0x10 in wire order. The harness declares the fields in offset order and
  evaluates the struct literal in wire order; abci.rs declares them in wire order (at_18, at_8, at_10), which
  placed them at 8, 0x10, 0x18 in a scratch build (not logged, not part of the evidence).
- The byte-vector arm is inlined and allocates with calloc (vec![0u8; len]) after the InvalidBytesLength check.
  claim_container_read::<u8> (as bincode uses for Vec<u8>) gives the limit test the target uses (qword tag
  compared with 0); claim_bytes_read called directly gave a dword compare with 1 in a scratch
  build (not logged, not part of the evidence).
- The register assignment around the memcpy matches only when SliceReader::read is not inline(always), so it
  is inlined after ThinLTO import rather than in the app crate pre-link. This is a property of the rebuild
  that the negative control shows; it is not proof of the original attribute.
- The 128-byte field: #115 compares the first qword of its Result with 0x8000000000000004 (Err) and the
  drop landing pad is followed by a terminate pad, so dropping the greeting may unwind. Hash in main.rs is a
  layout stand-in with those two properties (a Vec, a Box<dyn Any> and eleven u64); abci.rs models
  this field as Box<GreetingHash>, which this window contradicts (the field is inline, 128 B).

## Unknowns and limits

- The real type and decoder of the 128-byte field (0x582b520) are not reconstructed; only its size, niche
  and the unwind property of the enclosing drop are fixed by this window.
- Byte identity is relocation-qualified: the 92 relocation bytes are resolved at 115 and reported, not rebuilt
  by a final link. The jump table and string data are not part of the window.

## Reproduction

    cd research/work-items/RE-005-node115-serialization-abci-greeting-decode-from-slice && sha256sum -c MANIFEST.sha256 && cd -
    python3 research/work-items/RE-005-node115-serialization-abci-greeting-decode-from-slice/rebuild.py --check
    python3 research/work-items/RE-005-node115-serialization-abci-greeting-decode-from-slice/rebuild.py --rebuild
    python3 research/work-items/RE-005-node115-serialization-abci-greeting-decode-from-slice/rebuild.py --negative
    python3 research/work-items/RE-005-node115-serialization-abci-greeting-decode-from-slice/static_data.py
    python3 -m unittest tests.test_serialization_abci_greeting_decode_from_slice_115 -v
