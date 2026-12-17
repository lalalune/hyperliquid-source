RE-001 (issue 3906) | node 115 bucketed window constructor: byte identity

Target: Linux x86-64 node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source: src/node115-base/src/bucket_guard/window.rs (BucketWindow::new,
emitted through the monomorphic new_u64_window), built with rustc 1.95.0,
release, overflow-checks=true, codegen-units=1, vendored chrono 0.4.38.

Observed (offline.log, produced by replay.py on the committed tree):
- .eh_frame FDE 0x36738e0..0x3673a02 (290 bytes) is not covered by any
  registered window before this packet.
- One direct caller, the call at 0x3f18a4e, preceded by mov esi, 3.
  The body occurs once in the image.
- The rebuilt function section is 290 bytes, raw equal to the target in all
  290 bytes, with no relocations in either body. All 2320 single-bit
  mutations of the source body are rejected by the comparison.

What the bytes do (inferred from the matching source, not from names):
- caps the seconds argument at 0x2a300 (172,800) and multiplies by 1,000;
- divides 0x757b12c00 (31,536,000,000 ms, 365 days) by that period, divides
  the zero-floored Unix milliseconds of the NaiveDateTime argument by the
  period, and keeps the larger quotient;
- writes a 56-byte value: an empty VecDeque (cap 0, dangling pointer 8,
  head 0, len 0), the period in ms at +0x20, the bucket at +0x28 and zero
  at +0x30.
- There is no divide-by-zero check, so the seconds argument is a NonZeroU64
  (or another type with a nonzero range) in the original.

Unknowns: the original crate, module and type names; the element type of
the ring (only its 8-byte alignment is fixed by the dangling pointer); the
meaning of the trailing word. The names here are descriptive.
src/action-dispatch/src/reference_oracle/prices.rs models the caller side
as Series with a BTreeMap first field; the dangling pointer 8 in the
constructor is a Vec/VecDeque shape, not a BTreeMap root. That model is in
another lane and is not changed here.

Registration: 0x36738e0..0x3673a02 (290 bytes) is registered in
research/byte-windows/fp-foundation.json as
node115-fp-foundation-bucket-window-36738e0, source offset 0 into bodies.bin,
with evidence_sha256 pins for bodies.bin and windows.json. Behaviour tests:
src/node115-base/tests/bucket_window.rs. This is one function window; it does
not close the foundation identity gate.
