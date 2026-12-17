# RE-008 / #3926 · Node #115 derived Clone for {String, 0xb0-byte field} (0x5b5c100, 183 B)

Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the
captured binary is read, never run, and the harness binary is built but never run.

## Observations (verify.py output in offline.log)

- 0x5b5c100..0x5b5c1b7 is one complete .eh_frame FDE (183 B) with one direct caller, 0x5b3fc9c,
  inside a large enum Clone. The residual ledger attributes it to consensus.
- The cargo harness (rustc 1.95.0, release, lto = thin, codegen-units = 1, overflow-checks)
  emits a 183-byte function with the same 155 non-relocation bytes. Two builds give the same
  body. Flipping any single bit fails unless it falls in one of the 7 relocation fields.
- Each of the 7 relocation fields is decoded from the #115 bytes and checked against the
  harness symbol before it is written into the linked prediction, which then equals the
  target bytes:
  - _rjem_malloc and _rjem_sdallocx: GOT slots 0x64df480 and 0x64df4a0, RELATIVE to the
    registered tikv-jemalloc-sys windows 0x6355830 and 0x635de30;
  - memcpy: GOT 0x64df508 (GLOB_DAT memcpy), twice;
  - alloc::raw_vec::handle_error: GOT 0x64df498, RELATIVE to the registered 0x141e264;
  - _Unwind_Resume: PLT 0x63f0a50, JUMP_SLOT 0x64ee178;
  - the out-of-line clone of the second field: direct call to 0x5b5ce60, a complete FDE start.

## Result

1 new consensus window, 183 bytes, relocation-qualified and linked-equal. The overlap scan was
empty before registration.

## Model and inferences (not proven by bytes)

- harness/app/src/main.rs writes the field-by-field Clone the way derive(Clone) expands it, on
  struct Pair { name: String, rest: Opaque176 }. Opaque176 ([u64; 22]) stands in for the
  unknown 0xb0-byte second field. Its own Clone is out of line and can panic, which the #115
  body needs: it clones into a stack temporary, memcpys 0xb0 bytes into place, and has a
  landing pad that frees the String with sdallocx before _Unwind_Resume.
- inline(never) on Pair::clone stands in for the #115 caller keeping it out of line. The types
  live in the binary crate, which makes the clone internal. That gives the convention #115
  shows, where the sret pointer is not copied into rax.
- fakejem.c is an ABI stub for the tikv-jemalloc-sys entry points. It is built as a shared
  object only so the allocator calls stay GOT-indirect, as in #115. The global allocator in
  main.rs follows tikv-jemallocator 0.6's flags rule (align <= 16 and align <= size map to 0).
- The real field types are unknown. 0x5b5ce60 (the second field's Clone) is not identified
  here.

## Reproduce

python3 -B research/work-items/RE-008-node115-string-pair-clone/verify.py
(needs cargo/rustc 1.95.0 and a C compiler; no crates are downloaded)

## Replaying the two observed harness layouts

The original packet fails at `ValueError: records.json` on the second Linux host.
With the same rustc, the live body hash is `b677f1ca…` and the section-relative addend
at +86 is 39180 instead of 39164. The call displacement there stays +758. The five GOT
displacements at +40, +63, +118, +149 and +171 and the PLT displacement at +179 are
each 16 smaller. The cause of the link layout change is unknown.

`host-layout.log` preserves the live bytes, the seven decoded destinations and selected
`readelf -Ws` and `readelf -rW` rows. The verifier checks the local symbols and slots,
then runs the original target comparison on the live bytes. Only for packet reproduction
does it reverse the measured shift. It requires the original body SHA-256, identical
raw comparison including difference offsets, and byte-identical records. The two-layout
test flips one bit at each of 183 positions in each body and rejects inconsistent and
unknown addends. This changes no #115 mask, window, attribution or helper identity.
