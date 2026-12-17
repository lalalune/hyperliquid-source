# RE-005: node 115 0x5821940 decode_from_slice::<EvmKvsMsg> (342 B), relocation-qualified match

- Target: artifacts/node/115/hl-node, Linux x86-64 node 115,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 (parsed, never executed).
- Component: serialization (acceptance issue 3907, audit 3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14) via cargo --release --offline on harness/ (opt-level 3,
  lto thin, overflow-checks, codegen-units 16, tikv-jemallocator 0.6.0), RUSTFLAGS
  -Csave-temps -Csymbol-mangling-version=v0. No -Z or comparison flags.
- Harness: Cargo.toml, Cargo.lock and the two package manifests are copied unchanged from
  RE-005-node115-serialization-key32-arc-vec-decode/harness. bincode_fork/src/lib.rs is
  RE-005-i3929-serialization-vec-decode/bincode_fork.rs with two appended items: impl Decode for u32
  (an out-of-line call target here) and decode_from_slice. app/src/main.rs is new.

## Observations (offline.log)

1. The .eh_frame FDE 0x5821940..0x5821a96 (342 B) compiles to 308 raw-equal bytes and 302/302 equal
   non-relocation bytes, with 10 relocations (40 B). The rebuild is deterministic (--rebuild compares the fresh
   build against the committed bodies.bin and records.json).
2. Relocation destinations at 115: 0x5821150 (registered u32 decode), 0x5825670 (registered
   decode_vec_with::<(Box<[u8]>, Box<[u8]>)>), 0x57e1ab0 (registered drop_in_place, landing pad),
   0x4e04cc0 (element decoder passed as a function pointer, not registered), 0x938568 (bytes EvmKvsMsg),
   0x451270 (24-byte static whose u32 words are 0, 0, 0, 1: AllowedEnumVariants::Range with min 0, max 1),
   0x64b0f20 (panic Location), 0x64df848 (panic_const_sub_overflow GOT slot), 0x63f0a50 (_Unwind_Resume PLT).
   The field at +240 belongs to a shufpd with a trailing imm8, so the reported field destination 0x4561ef is
   one byte before the constant actually addressed (0x4561f0, two qwords 0 and 9: the length of EvmKvsMsg).
3. Negative control: the same harness with codegen-units 1 (--negative) compiles the function to 334 B, so it
   cannot match the 342 B FDE. A single-crate rustc build of the same source (scratch, not committed) also
   differed, in the order of the error-path stores; that result is not part of the evidence here.

## Inferences

- The function is bincode_fork::decode_from_slice::<EvmKvsMsg, Configuration>: DecoderImpl with reader
  SliceReader, config Configuration (16 B, limit Option<usize>, passed in rcx/r8) and bytes_read 0; a
  derive-style enum decode (u32 index; 0 => Batch(Vec<(Box<[u8]>, Box<[u8]>)>), 1 => Done, else
  UnexpectedVariant); then bytes_read = src.len() - remaining with an overflow check. The variant set matches
  src/node-runtime (EvmKvsMsg) and RE-012-node115-stream-protocols.
- The registered drop at 0x57e1ab0 is labelled drop_in_place::<Option<Vec<(Box<[u8]>, Box<[u8]>)>>>; here it
  drops the EvmKvsMsg temporary. Both types have the same layout and drop code (Done uses the Vec capacity niche),
  so this is consistent but does not tell the two apart.

## Unknowns and limits

- The element decoder 0x4e04cc0 is not reconstructed; the harness passes a stub (dec_row) because only the
  relocated function-pointer field is in this window.
- Byte identity is relocation-qualified: the 40 relocation bytes are resolved at 115 and reported, not rebuilt
  by a final link.

## Reproduction

    cd research/work-items/RE-005-node115-serialization-evmkvs-decode-from-slice && sha256sum -c MANIFEST.sha256 && cd -
    python3 research/work-items/RE-005-node115-serialization-evmkvs-decode-from-slice/rebuild.py --check
    python3 research/work-items/RE-005-node115-serialization-evmkvs-decode-from-slice/rebuild.py --rebuild
    python3 research/work-items/RE-005-node115-serialization-evmkvs-decode-from-slice/rebuild.py --negative
    python3 -m unittest tests.test_serialization_evmkvs_decode_from_slice_115 -v
