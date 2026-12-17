RE-005: node #115 newtype-over-[u8; 32] decoders (4 caller FDEs, 460 B raw-equal)
===============================================================================

- Target: Linux x86-64 node #115, artifacts/node/115/hl-node,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 (parsed, never executed).
- Component: serialization (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, -Copt-level=3 -Coverflow-checks=yes
  -Csymbol-mangling-version=v0 -Crelocation-model=pie, caller crate built with --emit=obj against the bincode-fork
  copy in harness/bincode-fork (copied unchanged from RE-005-node115-bincode-fork-cross-cgu-reloc-placements/harness).

Observations (offline.log)
--------------------------
- harness/newtype.rs defines a newtype G([u8; 32]) whose Decode impl is Ok(G(decode_u8_array::<32, _>(d)?)) and an
  entry fn dg over DecoderImpl<SliceReader, Configuration>. The compiled dg is 115 B with one relocation, a PLT32 call
  to decode_u8_array::<32> at +14.
- Exactly four 115-B FDEs in #115 equal the compiled body outside that call field:
  0x2941350, 0x2e4c0d0, 0x4e182e0, 0x5434b30. None was in research/byte-windows.json before this packet; all four
  are newly registered (ids node115-fp-re005-newtype32-*).
- The compiled decode_u8_array::<32> body (outside its own relocation fields) has exactly two FDE copies in #115,
  0x2cd7ca0 and 0x5821430, both already registered (node115-fp-w6-serialization-*). Placing each call at the nearest
  copy, without reading the measured field, makes all four windows raw-equal: 460/460 B.

Inferences and unknowns
-----------------------
- Inference: each window is a Decode impl (derive-style) of some 32-byte newtype in a caller crate, monomorphized for
  SliceReader. Which first-party type each one is (hash, address, signature half, ...) is unknown; the label says
  unidentified on purpose. Whether such caller-type impls belong to serialization or to the caller's component is
  the ownership question left open by RE-005-node115-serialization-caller-frontier; they are attributed to
  serialization here because the whole body is bincode_fork Decode code.
- Not measured: the .eh_frame records of these four FDEs (the unwind packet does not cover them yet).
- These 4 windows were among the 135 unregistered caller FDEs counted by the caller-frontier census.

Reproduce
---------
    python3 research/work-items/RE-005-node115-serialization-newtype-u8x32-decode/rebuild.py --check
    python3 research/work-items/RE-005-node115-serialization-newtype-u8x32-decode/rebuild.py --rebuild
    python3 -m unittest tests/test_serialization_newtype_u8x32_decode_115.py
