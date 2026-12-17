# RE-005: node 115 0x5821720 decode_from_slice::<S{key: [u8; 32], n: u64}> (531 B), relocation-qualified match

- Target: artifacts/node/115/hl-node, Linux x86-64 node 115,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 (parsed, never executed).
- Component: serialization (acceptance issue 3907, audit 3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14) via cargo --release --offline on harness/ (opt-level 3,
  lto thin, overflow-checks, codegen-units 16, tikv-jemallocator 0.6.0), RUSTFLAGS
  -Csave-temps -Csymbol-mangling-version=v0. No -Z or comparison flags.
- Harness: Cargo.toml, Cargo.lock, both package manifests and bincode_fork/src/lib.rs are copied unchanged
  from RE-005-node115-serialization-evmkvs-decode-from-slice/harness. app/src/main.rs is new.
- Newly registered window: node115-fp-re005-u64-key32-decode-from-slice-5821720 (fp-serialization.json).
  Before this packet the FDE was unregistered; RE-005-node115-bincode-fork-cross-cgu-identity lists it as
  owner caller_crate, category caller_decode_from_slice (Location lib.rs:171:22, like 0x5821940).

## Observations (offline.log)

1. The .eh_frame FDE 0x5821720..0x5821933 (531 B) compiles to 521 raw-equal bytes and 519/519 equal
   non-relocation bytes, with 3 relocations (12 B). --rebuild compares a fresh build with the committed
   bodies.bin and records.json.
2. Relocation destinations at 115, read back by rebuild.py on every run: +65 call -> 0x5821250 (registered
   serialization u64 decode node115-fp-w6-serialization-5821250); +521 panic Location 0x64b0f20 =
   z_forks/bincode-fork/src/lib.rs:171:22; +527 GOT slot 0x64df848, R_X86_64_RELATIVE to 0x1681e40, registered
   with label core::panicking::panic_const::panic_const_sub_overflow (the same symbol as the compiled relocation).
3. Negative controls (--negative): codegen-units 1 compiles to 483 B; variants/helper.rs (the same 32-byte read
   placed in a generic inline helper fn arr::<N> that K::decode calls) compiles to 531 B with 18 differing
   non-relocation bytes at offsets 242..263.
4. --twins: no other FDE of 531 B in 115 is equal to the body outside the relocations.
5. The three callers (0x4e491d8, 0x4e4924d, 0x4e4934b) pass ecx = 1, i.e. a Configuration whose limit is Some
   (objdump lines in offline.log).

## Inferences

- The function is bincode_fork::decode_from_slice::<S, Configuration> where S::decode reads a u64 (out-of-line
  call) and then a 32-byte array inline (claim_bytes_read(32), UnexpectedEnd { additional: 32 - remaining },
  copy). The result places the array at offset 0 and the u64 at 32 (repr(C) S { a: K, n: u64 } here).
- The array read written directly in the key newtype's Decode impl, with the newtype in its own module, decides
  the IR order of one load in the success path. Scratch work (not committed, not part of the evidence): moving
  that single i64 load below the 7-byte memcpy in the helper.rs IR and running llc gives the target bytes; the
  helper shape keeps the load first, which is the 18-byte difference in observation 3.

## Unknowns and limits

- The record type's real name and field names are not recovered; K and S are stand-ins with the observed layout
  and wire order. Its callers are not reconstructed.
- Byte identity is relocation-qualified: the 12 relocation bytes are resolved at 115 and reported, not rebuilt by a
  final link.

## Reproduction

    cd research/work-items/RE-005-node115-serialization-u64-key32-decode-from-slice && sha256sum -c MANIFEST.sha256 && cd -
    python3 research/work-items/RE-005-node115-serialization-u64-key32-decode-from-slice/rebuild.py --check
    python3 research/work-items/RE-005-node115-serialization-u64-key32-decode-from-slice/rebuild.py --rebuild
    python3 research/work-items/RE-005-node115-serialization-u64-key32-decode-from-slice/rebuild.py --negative
    python3 research/work-items/RE-005-node115-serialization-u64-key32-decode-from-slice/rebuild.py --twins
    python3 -m unittest tests.test_serialization_u64_key32_decode_from_slice_115 -v
