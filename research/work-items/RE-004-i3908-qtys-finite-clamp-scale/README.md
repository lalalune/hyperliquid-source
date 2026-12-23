# RE-004: six #115 quantity scaling functions and the clamp they share

Issue #3908, component `assets`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

| Function | Component | Size | Raw-equal | Registry |
|---|---|---|---|---|
| 0x46dc0b0..0x46dc2c7 | assets | 535 B | 471 B | new window |
| 0x46a6aa0..0x46a6b4a | assets | 170 B | 138 B | already registered, source corrected |
| 0x2bde660..0x2bde713 | assets | 179 B | 143 B | already registered, source corrected |
| 0x54a70a0..0x54a7153 | assets | 179 B | 145 B | already registered, source corrected |
| 0x44811d0..0x44812b0 | risk | 224 B | 201 B | already registered, source corrected |
| 0x44812b0..0x4481374 | risk | 196 B | 172 B | already registered, source corrected |

All six are equal outside relocation fields. Only 0x46dc0b0 adds compared bytes
(535). The earlier sources of the other five used
`(i64::MAX as f64).next_down()` as the upper bound (packets
`RE-004-node115-stream-e1-thinlto-logic-and-debug-byte-matches`,
`RE-004-node115-stream-e1-orderbook-assets-logic-byte-matches` and
`RE-007-node115-risk-exchange-vaults-logic-byte-matches`). #115 loads 2^63 from
0x459360, both for the test and for the clamp. The bytes were equal outside the
relocation fields, so the wrong constant went unnoticed.

`build.py` follows each relocated operand in the compiled object and in #115.
It requires equal constants, strings and source locations, and lists the
called functions. `offline.log` has the output.

## Observations

- The four assets functions check the sign of an i64 and panic with `TryFromIntError` at
  `l1/src/qtys/mod.rs:847:1`. Column 1 fits a macro call at item level.
- The product with the f64 factor becomes 0 when it is not finite. Otherwise it is
  limited to [-2^63, 2^63] and cast to i64 with saturation. 0x46a6aa0
  and 0x46dc0b0 then limit the checked quantity to at least 0. 0x2bde660 and
  0x54a70a0 scale by one minus the fraction and keep the sign.
- 0x44811d0 and 0x44812b0 scale by the f64 at +0x4e0 of their first argument and
  limit the result to plus or minus i64::MAX / 100.
- 0x46dc0b0 takes a 0x88-byte record by pointer and returns a copy. It scales the
  words at +0x60 (sign-checked), +0x78 and +0x80. The words at +0x68 and +0x70
  and all other fields are copied.
- Its unwind path frees an optional vector of 32-byte elements at +0x28 with
  `sdallocx`.

## Inferences

- The clamp is in a different crate from `l1`. When it is in the same crate, rustc
  inlines it before LLVM runs, and LLVM merges the two range tests into one test
  of the absolute value. #115 has two tests.
- The five words from +0x60 form one `Copy` struct, which is read before the record
  is moved. The words at +0x68 and +0x70 are separate fields.
- All type, field and function names in `harness/` are ours. The meaning of the
  three scaled totals and the identity of the 0x88-byte record are unknown.

## Reproduce

```sh
python3 research/work-items/RE-004-i3908-qtys-finite-clamp-scale/build.py --rebuild --negative
python3 tools/run_tests.py --only tests/test_assets_qtys_finite_clamp_scale_115.py
```

Toolchain: rustc 1.95.0, `opt-level=3`, overflow checks on, thin LTO, one codegen
unit per crate. Negative controls: the old upper bound fails on the constant at
0x459360, and reading the totals after the move changes 8 bytes.

## Limits

The caller of 0x46dc0b0 was not examined. The harness declares the jemalloc
functions and does not link them. This packet does not change the identity gate.

## Toolchain note (2026-12-23)

With the rust-src component installed for 1.95.0, rustc writes the inlined std panic locations with the local rustlib/src path instead of /rustc/<commit>, and build.py --rebuild stops at the first data operand (0x44d520). build.py now passes --remap-path-prefix <rustc --print sysroot>/lib/rustlib/src/rust=/rustc/<commit-hash> (59807616e1fa for 1.95.0), which changes nothing on a toolchain without rust-src. Both runs are in offline.log. The l1/src/qtys/mod.rs:847:1 location is placed by place_at_line at build time, and the rebuild compares its content with node 115 like every other data operand. A static scan of harness/ (tools/panic_locations_115.py) does not see it.
