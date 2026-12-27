# RE-002-i11389-vendor-wave9

Offline Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
reconstruction packet for issue `#11389` (`vendored-crates` / `serde_json` `.text` coverage).

## Scope (2 net-new complete `.eh_frame` FDEs, `3,629 B`, `0` non-reloc diffs)

1. **`0x159ce70..0x159d51e` (`1,710 B`)** — `node115-i11389-w9-serde-json-value-serialize-159ce70`
   - `<serde_json::value::Value as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>>>` (CGU variant 1, `-C codegen-units=6`, ThinLTO).
   - Outlines `serde_json::ser::format_escaped_str_contents` (3 sites), `CompactFormatter::serialize_i64` (1 site), and `CompactFormatter::serialize_u64` (1 site) while keeping `SerializeMap::serialize_entry` outlined pre-LTO so ThinLTO proves `readonly captures(none)` on `%serializer` and tail-merges the `Value::Object` arm.
2. **`0x173edc0..0x173f53f` (`1,919 B`)** — `node115-i11389-w9-serde-json-value-serialize-173edc0`
   - `<serde_json::value::Value as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>>>` (CGU variant 2, `-C codegen-units=5`, ThinLTO).
   - Outlines `Serializer::serialize_str` (3 sites) and `itoa::Buffer::format<u64>` / `itoa::write` (1 site) while inlining the `i64` formatting path (including overflow checks) and preserving the non-void `Result` return ABI.

## Helper and operands of `0x159ce70`

- The build needs the function `w_nums` in [harness/src/bin/b_159ce70.rs](harness/src/bin/b_159ce70.rs), which writes unrelated number collections. Without it the match is lost (control
  `drop_w_nums_outlining_159ce70` in [offline.log](offline.log)). It is a build device and no claim about the node.
- `verify.py` compares the bytes outside the 29 relocation fields. It does not compare callees, the `memcpy` slot or the jump table, and `records.json` holds no symbol for a field.
- Observation, read from the node on 2026-12-26 and not compared with the compiled object. The names are those of the registered windows at these addresses.

| Field offsets in the body | Target in the node | Name there |
| --- | --- | --- |
| 48 | `0x4685b4`, jump table | six entries: `0x159cead`, `0x159cfa9`, `0x159cf2f`, `0x159cf59`, `0x159ced4`, `0x159cfe2`, all inside the body |
| 151, 558, 1231 | `0x159ce70` | the function itself |
| 224 | `0x1599120` | `write_i64` |
| 276, 481, 639 | `0x159cbe0` | `serde_json::ser::format_escaped_str_contents` |
| 1040 | `0x1599300` | `write_u64` |
| 680, 713, 755, 803, 1016, 1270, 1300, 1333, 1366, 1408, 1447, 1483, 1519, 1552, 1585, 1621, 1660, 1697 | `0x14cac50` | `RawVecInner::reserve::do_reserve_and_handle` |
| 1096 | slot `0x64e13d0`, relocated to `0x5d0e4c0` | `zmij` writer for `f64` |
| 1145 | slot `0x64df508` | import `memcpy` |

## Provenance & Hygiene

- Built offline with `rustc +1.95.0` (`--offline --locked`, empty `CARGO_HOME`, `CARGO_INCREMENTAL=0`), `opt-level = 3`, `debug = 1`, `panic = "unwind"`, `lto = "thin"`, `overflow-checks = true`.
- 100% repo-vendored crates (`serde_json 1.0.154` with `preserve_order`, `raw_value`, `unbounded_depth`; `serde 1.0.229`; `serde_core 1.0.229`; `itoa 1.0.11`; `zmij 1.0.23`; `tikv-jemallocator 0.6.0`), `#![forbid(unsafe_code)]`, zero `signal-hook-registry`.
- `verify.py --check` is strictly read-only; disk generation is gated behind `--generate`.
- Validated with deterministic `--double-build`, Rust unit tests (`cargo test --offline --locked`), byte-flip controls, and compiled source negative controls (`--controls`).
