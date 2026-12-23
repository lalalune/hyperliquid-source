RE-002-node115-p05-rmp-result-drop
==================================

Scope: two node 115 functions, 0x300ea50..0x300ebae (350 B) and
0x301ab70..0x301ad09 (409 B), 759 B in all, registered in
research/byte-windows/dep-rust-core-p05-rmp-result-drop.json.

Observation
- 0x300ea50 switches on the u8 tag at +0: tag 9 drops a Vec of 192-byte
  elements whose only owned field is an Option<bytes::Bytes> at +0x28 (vtable
  drop slot +0x20, null vtable = None); tags 0 and 1 tail-call the registered
  drop_in_place::<std::io::Error> 0x3025e80 on +8; tags 5 and 6 free a
  String at +8; tags 2, 3, 4, 7, 8 own nothing. That is exactly
  rmp_serde 1.3.0 decode::Error (InvalidMarkerRead(io::Error),
  InvalidDataRead(io::Error), TypeMismatch, OutOfRange, LengthMismatch,
  Uncategorized(String), Syntax(String), Utf8Error, DepthLimitExceeded) with
  Ok(Vec<T>) in the niche tag 9.
- All three calls to it are in rmp-serde Deserializer::any_inner
  (0x3359a60, registered under vendored-crates), at 0x335a190, 0x335a19f,
  0x335a1bb.

- 0x301ab70 tests a u8 Result tag at +0 (Ok = 0); Err drops the same
  rmp_serde decode::Error at +8 (io::Error via 0x3025e80 on +0x10, String at
  +0x10). Ok drops a VecDeque (cap +8, ptr +0x10, head +0x18, len +0x20) of
  40-byte elements, each owning a Vec of 96-byte Copy items at +0x10, walking
  both ring halves. Its three callers are in rmp-serde any_inner for
  VecDeque<_> (0x3154b50, registered under vendored-crates).

Result (offline.log)
- harness/ (rustc 1.95.0, ThinLTO, rmp-serde 1.3.0, bytes 1.11.1,
  tikv-jemallocator 0.6.0) emits
  drop_in_place::<Result<Vec<Elem>, rmp_serde::decode::Error>> and
  drop_in_place::<Result<VecDeque<E>, rmp_serde::decode::Error>> with the same
  bytes as node 115 outside relocation fields (350 and 409 B); two separate
  builds give the same bodies and relocations. 718 of 759 bytes are equal
  before relocation.
- Relocations: switch table, two _rjem_sdallocx, _Unwind_Resume and
  panic_in_cleanup resolve equal. The io::Error drop call resolves to the
  registered drop_in_place::<std::io::Error> window 0x3025e80; relmatch
  flags it (in both windows) only because that callee is 209 bytes in node 115 and 173 in this
  probe (the callee is compiled in another context there). census.py allows
  exactly that one difference and records it per window.

Inference
- Elem (repr(C) [u64; 5], Option<Bytes>, [u64; 15]) and E (repr(C)
  [u64; 2], Vec<[u64; 12]>) are layout-equivalent representatives; the real
  element types that any_inner decodes are not identified. The drop glue depends only on that layout.
- Probe devices: the Vec is built in a separate non-inlined function and the
  io::Error drop has its address taken, so that Vec<Elem> drop inlines into
  the Result drop and the io::Error argument is passed by pointer, as in
  node 115.

Reproduce
  bash research/work-items/RE-002-node115-p05-rmp-result-drop/build.sh $TMPDIR/pb1
  python3 research/work-items/RE-002-node115-p05-rmp-result-drop/census.py rebuild $TMPDIR/pb1/objects
  python3 research/work-items/RE-002-node115-p05-rmp-result-drop/census.py self-test
