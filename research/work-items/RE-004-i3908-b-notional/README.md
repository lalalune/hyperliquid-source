# RE-004 / Issue #3908 — upper perp notional check at 0x5b00f70

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9c87331edb. Partial comparison only. No window, denominator or gate.

## What the callers pass

The direct calls at ELF VAs 0x517ad1b and 0x517be0b both target the
223-byte FDE [0x5b00f70, 0x5b0104f). At 0x517acc2..0x517ad1b the caller
stores the two prices, asset, lots and multiplier at +0, +8, +16, +24,
+32 and the 20-byte owner at +40 relative to rsp+0xf0. The result lives
at rsp+0x60. A word other than 0x1a2 sends the caller to 0x517ae91
where seven 16-byte moves forward the error. A 112-byte aligned projection
with a u16 error range follows this copy and the niche evidence in
[the action check](../RE-010-node115-action-check-2bdb920/README.md).
Only 0x6c with binary64 at +8 and 0x6d are produced as errors here.
The endpoint variants constrain the layout. Their payloads are opaque.
Names and units use the existing [perp order interpretation](../RE-010-node115-exchange-perp-orders/README.md).

## Evidence

The earlier scalar API took a resolved cap callback. The independent
`src/node115-assets/src/perp_notional/native.rs` now passes the actual
option, asset and multiplier to the lookup. The first unsigned product
must fit and be at most floor(u64::MAX / 10). The second must be less
than i64::MAX and at most the cap. Overflow of the second product still
calls the resolver and reports its return value divided by one million.
The address option is built before testing that overflow.

The linked edition 2021 probe (rustc 1.95.0, ThinLTO, opt 3, overflow
checks, tikv-jemallocator 0.6.0) preserves relocations with GNU
`--emit-relocs`. A small three-variant enum instead returned values
in registers. The projected Result and owned row recover the indirect
result and full extent. See records.json for the complete raw comparison
and body.bin for unmodified linked STT_FUNC bytes. 208/223 bytes are
raw equal in the recorded build. The 15 differences fall inside four
disp32 fields. No bytes were placed. No comparison is registered.

| Field offset | Binding on #115 | Width read |
| --- | --- | --- |
| 0x78 | GOT 0x64e4e88 resolves to 0x3d19870 | 8 |
| 0xa2 | .rodata 0x451210, unpack constants | 16 |
| 0xaa | .rodata 0x450170, subtraction constants | 16 |
| 0xbe | .rodata 0x4599a0, 1000000.0 | 8 |

All 40 literal bytes agree. The probe calls the previously published
[cap implementation](../RE-004-node115-perp-notional-cap/README.md).
Its 545-byte linked function (cap.bin) agrees outside that packet's
seven displacement fields. That implementation still uses substitute
allow-list and table functions, and its source Location differs.
The caller comparison remains uncredited until those references close.
No separate comparison or new ownership claim for the callee.

## Reproduce from the repository root

```sh
P=research/work-items/RE-004-i3908-b-notional
python3 "$P/verify.py" --rebuild
python3 -m unittest -v tests.test_assets_b_notional_115
cargo +1.95.0 test --locked --offline --manifest-path src/node115-assets/Cargo.toml
sha256sum -c "$P/MANIFEST.sha256"
```

Python 3.12.3 and GNU readelf/objdump 2.42. The verifier resolves the
linked GOT relocation and actual .rodata bytes on every rebuild.
Absolute link positions can change with build paths. The static replay
checks saved hashes, all differences and operand bindings. The Python
controls cover a wrong GOT slot, literal corruption, opcode corruption
and truncation. Rust tests exercise lookup arguments, equality, overflow,
short-circuiting and row sizes. Timings and build chatter omitted from
offline.log. Neither captured binary nor the compiler probe is executed.
