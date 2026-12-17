# RE-004 · Issue #3913 · Unsigned scalar rejection

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9819f793e9. The lower fees inventory bracket includes the 150-byte
FDE at 0x36a54a0. The overlap check identified the existing exchange window
`node115-alt-decode8-36a54a0`. No new registration or gate change.

## Observations and reconstruction

The cold specialization zero-extends sil, supplies Unexpected tag 1 with
an eight-byte payload, constructs a custom error and writes the failure
tag plus its 32-byte payload. The serde_core 1.0.229 unsigned visitor and
the compiler's two formatting objects explain the message reconstructed
by the fees crate in rate_error.rs. This is a decoded unsigned byte.
Reading a raw MessagePack marker requires a separate dispatch step.

The independently rebuilt Rust STT_FUNC equals all 150 saved compiler
bytes from RE-008-alt-exchange-book-records. The target agrees on 131
bytes, including all 130 outside the five unplaced ELF fields. Each
displacement is checked against its own destination. No alignment padding
or inferred addresses enter the compiler output.

| Field offset | ELF kind | Binding |
|---|---|---|
| 43 | PC32 | 0x64676a0, visitor vtable, size 0 and alignment 1 |
| 65 | GOTPCREL | 0x64dfed0 resolves to Unexpected Display via RELATIVE |
| 87 | PC32 | 0x452a050, Display forwarding shim |
| 99 | PC32 | 0x44f07a, 30-byte invalid-type formatting template |
| 109 | PLT32 | 0x3046740, rmp_serde decode Error::custom |

Vtable offset 24 resolves to Expected::fmt at 0x36cd3f0. Its PC32 field
at offset 14 points to the exact 28 bytes `tuple struct FeeRateMapSerde`
at 0x79cd41. The verifier follows both compiler and target links.
dependencies.bin holds only compiler output, concatenated in records.json
order. Every dependency agrees in size and outside its own relocations.
Transitive helper calls remain open. No dependency earns credit here.

Three other lower FDEs match after ignoring the same five fields. The
vtable differs for every one. The first two also change the Display
forwarder and custom error constructor. The tests reject all three,
all 1,200 single-bit target mutations, placed displacements, omissions,
a wrong expected name and corrupt vtable metadata.

## Offline replay

Run from the repository root with pyelftools, GNU readelf, rustc 1.95.0
(59807616e), edition 2021, opt-level 3, ThinLTO, overflow checks,
tikv-jemallocator 0.6.0 and save-temps. The rate-map rebuild script reuses
the locked RE-008 harness with the integrated fees type. The Rust test
covers every byte. No captured executable runs.

```sh
python3 -B research/work-items/RE-004-i3913-a-rate-error/verify.py --build
python3 -B -m unittest -v tests/test_fees_a_rate_error_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 tools/byte_window_overlaps.py
```
