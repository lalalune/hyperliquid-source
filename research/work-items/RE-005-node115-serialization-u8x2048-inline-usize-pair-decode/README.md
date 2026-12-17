# RE-005: node 115 0x2cd9710 <S{buf: [u8; 2048], a: usize, b: usize} as Decode>::decode (308 B), relocation-qualified match

- Target: artifacts/node/115/hl-node, Linux x86-64 node 115,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 (parsed, never executed).
- Component: serialization (acceptance issue 3907, audit 3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14) via cargo --release --offline on harness/ (opt-level 3,
  lto thin, overflow-checks, codegen-units 16, tikv-jemallocator 0.6.0), RUSTFLAGS
  -Csave-temps -Csymbol-mangling-version=v0. No -Z or comparison flags.
- Harness: copied from RE-005-node115-serialization-evmkvs-decode-from-slice/harness. One addition to
  bincode_fork/src/lib.rs: impl Decode for usize, out of line like the u64 impl, because the #115 calls go to the
  registered usize decode 0x2cd7bb0. app/src/main.rs is new.
- Newly registered window: node115-fp-re005-u8x2048-inline-usize-pair-decode-2cd9710 (fp-serialization.json).
  RE-005-node115-serialization-u8x2048-usize-pair-decode matched the out-of-line-array sibling 0x5968840 and listed
  this inline-array sibling as not matched yet.

## Observations (offline.log)

1. The .eh_frame FDE 0x2cd9710..0x2cd9844 (308 B) compiles to 296 raw-equal bytes, 296/296 equal non-relocation
   bytes, 3 relocations (12 B). --rebuild compares a fresh build with the committed bodies.bin and records.json.
2. Relocation destinations, read back by rebuild.py on every run: +23 and +50 call -> 0x2cd7bb0, the registered
   serialization usize decode node115-fp-w6-serialization-2cd7bb0; +283 GOT slot 0x64df508, an R_X86_64_GLOB_DAT
   for memcpy, the same symbol as the compiled relocation.
3. Negative controls (--negative): codegen-units 1 gives 304 B; variants/one_layer.rs (one newtype layer over the
   array instead of two) gives 304 B.
4. --twins: no other FDE of 308 B in 115 is equal to the body outside the relocations.

## Inferences

- The function is the out-of-line Decode of a record laid out as {2048 bytes @0, usize @0x800, usize @0x808}. It
  reads two usize values and then the 2048 bytes (claim 0x800, UnexpectedEnd { additional: 0x800 - remaining }, copy).
  The buffer type is two newtype layers in their own module; the inner layer reads the array inline. The decode
  impl is inline(never) so it stays a separate function, as in 115.

## Unknowns and limits

- Type and field names are not recovered; S, B and B0 are stand-ins with the observed layout and wire order. The
  callers are not reconstructed.
- Byte identity is relocation-qualified: the 12 relocation bytes are resolved at 115 and reported, not rebuilt by a
  final link.

## Reproduction

    cd research/work-items/RE-005-node115-serialization-u8x2048-inline-usize-pair-decode && sha256sum -c MANIFEST.sha256 && cd -
    python3 research/work-items/RE-005-node115-serialization-u8x2048-inline-usize-pair-decode/rebuild.py --check
    python3 research/work-items/RE-005-node115-serialization-u8x2048-inline-usize-pair-decode/rebuild.py --rebuild
    python3 research/work-items/RE-005-node115-serialization-u8x2048-inline-usize-pair-decode/rebuild.py --negative
    python3 research/work-items/RE-005-node115-serialization-u8x2048-inline-usize-pair-decode/rebuild.py --twins
    python3 -m unittest tests.test_serialization_u8x2048_inline_usize_pair_decode_115 -v
