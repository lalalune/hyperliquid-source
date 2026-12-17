# RE-005: node #115 0x4ece880, `<chrono::DateTime<Utc> as bincode_fork::Decode>::decode` (579 B)

- **Target**: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the binary is parsed, never executed.
- **Build**: `cargo +1.95.0 build --release --offline` on `harness/` plus the repository chrono 0.4.38 (`src/node115-base/vendor/chrono-0.4.38`, copied into the temporary workspace by `rebuild.py`; num-traits 0.2.19 from the cargo cache). opt-level 3, lto thin, overflow-checks, codegen-units 16, tikv-jemallocator 0.6.0. No `-Z` flags.
- **Result**: **reproduces** under relocations. 579 B, 551/551 non-relocation bytes equal, 554 raw-equal, 7 relocation fields (28 B). Newly registered as `node115-fp-re005-datetime-decode-4ece880` in `research/byte-windows/fp-serialization.json`. Every number is printed by `rebuild.py` in `offline.log`.

## Relocation destinations (read back from the node by rebuild.py)

| field | node destination |
|---|---|
| +67 call | 0x5659e00 `varint_decode_i64::<SliceReader>` (registered; serialization, vendored-crates dependency tag) |
| +98 call | 0x5821150 `<u32 as Decode>::decode` (registered serialization) |
| +236 GOT 0x64dfff0 | RELATIVE 0x1628f50 chrono `NaiveDate::from_num_days_from_ce_opt` (registered; foundation, vendored-crates dependency tag) |
| +470 GOT 0x64e0bc8 | RELATIVE 0x1689590 `<i64 as Display>::fmt` |
| +492 GOT 0x64e0270 | RELATIVE 0x1688a20 `<u32 as Display>::fmt` |
| +504 PC32 | 0x448063, the `format!` template; its 30 bytes equal the compiled template (`invalid time secs={} nsecs={}`) |
| +520 GOT 0x64df6e8 | RELATIVE 0x141e3a0 `alloc::fmt::format::format_inner` |

## Source shape (inferred from the controls)

The impl decodes `(i64, u32)` as a tuple with one `?` (the i64 decode is inlined: claim 8 bytes, then the out-of-line varint reader with byte order 0). It then matches `DateTime::from_timestamp(secs, nsecs)`: `Some(t) => Ok(t)`, `None` => `DecodeError::OtherString(format!(...))`. Logged controls that do not match: `ok_or_else` instead of `match` gives 583 B; separate `i64` and `u32` decodes give 512 B; a varint stand-in with a single caller (the byte-order argument constant-folded) gives 577 B. The semantics match `src/bincode-fork/src/de.rs` `BlockHeaderWire::decode_with_calendar` and RE-005-node115-bincode-fork-codec/header-time-admission (caller 0x59d5f3c).

## Not claimed

- The 579 B twin at 0x26e2c30 has the same shape but different direct callees (0x2935ae0, 0x2cd79c0; see `offline.log`). By rule (h) this source is not reused for it.
- The `Decoder`/`Reader` harness and the varint stand-in are the RE-005 harness models, not the original fork source.
