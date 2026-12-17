RE-005: node #115 0x29356c0, Decode of a struct {20-byte address, u64} (1 FDE, 228 B raw-equal)
==============================================================================================

- Target: Linux x86-64 node #115, artifacts/node/115/hl-node,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 (parsed, never executed).
- Component: serialization (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, -Copt-level=3 -Coverflow-checks=yes
  -Csymbol-mangling-version=v0 -Crelocation-model=pie, caller crate built with --emit=obj against the bincode-fork
  copy in harness/bincode-fork (copied unchanged from RE-005-node115-serialization-newtype-u8x32-decode/harness).

Observations (offline.log)
--------------------------
- harness/pair.rs: Inner([u8; 20]) decoded by decode_u8_array::<20>; Addr(Inner) decoded by Ok(Addr(Inner::decode(d)?));
  a #[repr(C)] struct S { a: Addr, n: u64 } whose #[inline(never)] Decode impl is
  Ok(S { a: Addr::decode(d)?, n: u64::decode(d)? }), instantiated for DecoderImpl<SliceReader, Configuration>.
- The compiled S::decode is 228 B with two relocations, PLT32 calls at +20 (decode_u8_array::<20>) and
  +75 (<u64 as Decode>::decode). Exactly one 228-B FDE in #115 equals it outside those two fields: 0x29356c0.
  Before linking, the only differing bytes are 20..22 and 75..77 (inside the call fields).
- Call placement (rebuild.py place), without reading the measured displacement:
  +20 goes to the nearest FDE whose body equals the compiled decode_u8_array::<20> outside its own relocation
  fields; there is exactly one, 0x2cd7d20 (already registered as node115-fp-w6-serialization-2cd7d20).
  +75 goes to the nearest registered window labelled <u64 as Decode>::decode: 0x2cd7ac0 (the other is 0x5821250);
  it is already registered as node115-fp-w6-serialization-2cd7ac0.
- After placement the linked body is raw-equal to #115 0x29356c0..0x29357a4 (228/228 B). The FDE extent equals
  the compiled length. 0x29356c0 was not in research/byte-windows before this packet; it is newly registered as
  node115-fp-re005-addr20-u64-29356c0.
- Negatives (rebuild.py --negatives, logged): one newtype layer instead of two gives 213 B; the same source
  without #[repr(C)] gives 228 B but differs outside the call fields (u64 laid out first); let-bindings instead of
  the struct literal give 232 B.

Inferences
----------
- The source type has the 20-byte field at offset 0 and the u64 at offset 0x18 inside the Ok payload, which a
  default-repr Rust struct would reorder; #[repr(C)] (or an equivalent layout constraint) is inferred.
- The two newtype layers are what reproduces the extra stack temporaries (frame 0xb8); a derived Decode on an
  address newtype that itself wraps a [u8; 20] newtype is a plausible origin. The real type and field names are
  unknown.
- The compiled <u64 as Decode>::decode body in this harness is 226 B and is not byte-equal to 0x2cd7ac0 (229 B);
  the +75 call identity rests on the existing registry label for 0x2cd7ac0, not on this packet.

Unknowns
--------
- Which crate and type this is, and its callers.
- The sibling 0x2935960 (375 B) decodes the same address and u64 and then calls 0x2cd7830 (signature decode);
  it is not covered here.

Files
-----
- rebuild.py: --check, --rebuild, --write, --negatives. bodies.bin: linked body. records.json: measured output.
- offline.log: raw output of rebuild.py --rebuild, --check and --negatives.
