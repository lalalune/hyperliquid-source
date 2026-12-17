# RE-008 / #3926 · Node #115 derived Ord::cmp for {String, u8, String, u32, fieldless enum} (0x5828f80, 179 B)

Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the
captured binary is read, never run. The harness object is compiled and never linked or run.

## Observations (verify.py output in offline.log)

- 0x5828f80..0x5829033 is one complete .eh_frame FDE (179 B). The residual ledger attributes it to
  consensus, by neighbour inference. Before this packet it was not registered. It has no direct call.
  It is reached by a tail jump at 0x57d5bc9, from inside a larger Ord::cmp that passes the two
  operands swapped and offset by 8.
- One rustc 1.95.0 object compile of harness/ord.rs (lib, opt-level 3, overflow checks,
  codegen-units 1) gives a 179-byte cmp_s. Its 171 non-relocation bytes equal the target. A second
  compile gives the same body.
- Both relocation fields are R_X86_64_GOTPCREL calls to memcmp. In the target both go through GOT
  0x64dfb50, GLOB_DAT memcmp. With them written in, the linked prediction equals the target bytes.
  Flipping any single bit fails unless it falls in a relocation field (179 controls).

## Result

1 new consensus window, 179 bytes, relocation-qualified and linked-equal. overlaps.py printed
nothing before registration.

## Model and inferences (not proven by bytes)

- The compare order and widths fix the declaration order and types as a: String, b: u8,
  c: String, d: u32, e: a fieldless enum. The enum is compared as a zero-extended discriminant with
  a signed compare. rustc's layout puts them at 0, 0x35, 0x18, 0x30 and 0x34; ord.rs asserts these
  offsets at compile time. The names, the enum's variants and the real Rust type are unknown.
- inline(never) on cmp_s stands in for the node keeping the derived cmp out of line.
- The Clone at 0x5b5bf30 (272 B, still unmatched) reads the same field offsets. That suggests the
  same struct, but this packet does not test it.

## Reproduce

python3 -B research/work-items/RE-008-node115-derived-ord-string-pair-struct/verify.py
(needs rustc 1.95.0; no crates are used)
