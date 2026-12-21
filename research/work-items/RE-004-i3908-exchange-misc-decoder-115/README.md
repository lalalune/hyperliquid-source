# RE-004 / Issue #3908: Offline `#115` Emulation & Rust Reconstruction of 12-Field `ExchangeMisc` MessagePack Decoder (`0x31050e0`)

## Scope & Target

- **Target binary**: Linux x86-64 node `#115`, `artifacts/node/115/hl-node` (`105,896,032 B`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). The binary is **never executed**; all behavior is extracted by static inspection and offline x86-64 emulation through `tools/x86_115.py`.
- **Entrypoint**: `0x31050e0..0x3107ed1` (`11,761 B`) — `ExchangeMisc::deserialize` over `rmp_serde::Deserializer<SliceRead>`.
- **Rust reconstruction**: [`src/node115-assets/src/exchange_misc.rs`](../../../src/node115-assets/src/exchange_misc.rs) (`#![forbid(unsafe_code)]`, 0 new external crates), cross-checked vector-for-vector by [`src/node115-assets/tests/exchange_misc_decoder_115.rs`](../../../src/node115-assets/tests/exchange_misc_decoder_115.rs).

## Calling Convention & Return ABI (`0x31050e0`)

- `RDI = out: *mut Result<ExchangeMisc, rmp_serde::decode::Error>` (`0xF8` bytes, returned in `RAX`).
- `RSI = de: *mut rmp_serde::Deserializer<SliceRead>`:
  - `+0x00`: base slice ptr, `+0x08`: base slice len
  - `+0x10`: current slice ptr, `+0x18`: remaining len
  - `+0x20`: peeked marker option tag (`1` = `None`), `+0x21`: peeked marker payload
  - `+0x22`: recursion depth budget `u16` (default `1024`)
  - `+0x24`: `is_human_readable: u8` (`0` for default binary `rmp_serde`)
- Return discriminant: `u64 [out+0x00] == 2` encodes `Err` (niche on `sgd`'s `Option<Duration>` tag `0`/`1`), with `rmp_serde::decode::Error` starting at `out+0x08`:
  - `0`: `InvalidMarkerRead`, `1`: `InvalidDataRead`, `2`: `TypeMismatch(Marker)` (`[m0, m1]` at `+0x09..+0x0b`), `3`: `OutOfRange`, `4`: `LengthMismatch(u32)` (`u32` at `+0x0c`), `6`: `Syntax(String)` (`(cap, ptr, len)` at `+0x10..+0x28`), `7`: `Utf8Error`, `8`: `DepthLimitExceeded`.

## 12-Field `ExchangeMisc` Layout & Wire Specification

| Idx | Field | Struct Offset | Size | Primary Callee FDE | Type & Wire Semantics | Default when omitted |
|---:|---|---:|---:|---|---|---|
| 0 | `uta` | `+0x60` | `0x20` | `0x318abf0..0x318b409` (`2,073 B`), `0x2f396c0..0x2f398e5` (`549 B`), `0x3190650..0x3190d39` (`1,769 B`) | `Map<User, (u64, AccountType)>`; accepts map or seq of 2-tuples; rejects duplicate keys (`duplicate key`); `AccountType`: `0`/`"technical"` vs `1`/`"treasury"` (also `bin` and 1-entry `{variant: nil}` map without depth decrement; non-1-entry map -> `LengthMismatch(len)`, non-nil payload -> `TypeMismatch(marker)`); internal storage transitions from sorted `Vec` (`n <= 64`) to `BTreeMap` (`n >= 65`, tag `0x8000_0000_0000_0000`) | **Required** |
| 1 | `mou` | `+0x10` | `0x50` | `0x3296e10..0x3298939` (`6,953 B`), `0x2f3d6a0..0x2f3d8c5` (`549 B`), `0x33065f0..0x3306cd9` (`1,769 B`) | `OracleUpdates { u: [Vec<(u64, PxPriv)>; 3], l: OracleSource }`; map (`"u"`, `"l"`, both required) or 2-elem seq; `PxPriv` (`0x2f629c0` + `0x3bd0300`) accepts non-zero `u64`/`i64`, `[NonZeroU64]`, or legacy 2-elem `[NonZeroU64, IgnoredAny]` (`>2` -> `LengthMismatch(2)`); `l`: `0`/`"Oracle"` vs `1`/`"ReferenceOracle"` | **Required** |
| 2 | `sgd` | `+0x00` | `0x10` | `0x2f404c0..0x2f405a0` (`224 B`), `0x46f3cb0..0x46f3df6` (`326 B`) | `Option<Duration(f64)>`; `nil` -> `None`; accepts `v.is_finite() && v >= 0.0` preserving exact IEEE-754 bits (including `-0.0` = `0x8000_0000_0000_0000` and positive subnormals); rejects negative (incl. negative subnormal), `±inf`, `NaN` with `Syntax("invalid Duration")` | `None` |
| 3 | `sog` | `+0xb0` | `0x10` | `0x2f413a0..0x2f42aa7` (`5,895 B`) | `BucketGuard { last_bucket: u64, bucket_millis: NonZeroU64 }`; struct offsets `+0xb0 = bucket_millis, +0xb8 = last_bucket`; **wire seq order is `[last_bucket, bucket_millis]`**; map keys `"last_bucket"`/`0`, `"bucket_millis"`/`1` (both required) | `{ last_bucket: 10_512_000, bucket_millis: 3_000 }` (`1971-01-01T00:00:00` at `0x464984` via `0x1567990`) |
| 4 | `tde` | `+0xf4` | `0x01` | `0x37ce740..0x37ce7d0` (`144 B`) | `bool` | `false` |
| 5 | `tce` | `+0xf5` | `0x01` | `0x37ce740..0x37ce7d0` (`144 B`) | `bool` | `true` |
| 6 | `i` | `+0xa0` | `0x09` | `0x2f3f030..0x2f3f9b4` (`2,436 B`) | `Option<(u64, bool)>`; `nil` -> `None` (tag `2`), `[u64, bool]` -> `Some` (tag `0`/`1`); len `0`/`1` -> `Syntax`, len `>= 3` -> `LengthMismatch(2)` | `None` |
| 7 | `mtpt` | `+0xc8` | `0x08` | `0x14b7aa0..0x14b7dbe` (`798 B`) | `usize` (`u64` on x86-64); accepts unsigned and non-negative signed integers | `1_000` (`0x3e8`) |
| 8 | `pmc` | `+0xe8` | `0x0c` | `0x3d4f3c0..0x3d4f3d1`, `0x2f6ca60..0x2f6cd46`, `0x2f6fa30..0x2f70424` (`deserialize_newtype_struct`), `0x472e750..0x472e8b9` (`NaiveDateTimeVisitor::visit_str`), `0x1620be0..0x1621728` (`parse_and_remainder`), `0x1627e60..0x16284c7` (`to_naive_datetime_with_offset`) | `NaiveDateTime` ISO string matching `#115`'s 18-item `chrono` format table (`0x6405668..0x6405818`: `1..=4` unsigned or signed `1+` year, `1..=2` month/day/hour/min/sec, Unicode `char::is_whitespace()` around delimiters/fields, optional `.` + `1+` digits with no whitespace around `.`, uppercase `'T'`), packed as `(yof: u32, secs: u32, nanos: u32)` with `yof = (year << 13) \| (ordinal << 4) \| year_flags` (`year_flags` low 3 bits in `1..=7`, bit 3 = non-leap); supports leap second `:60` (`secs = h*3600+m*60+59, nanos = 1e9+frac`), truncates `>9` fractional digits, years `-262143..=262142` | `1970-01-01T00:00:00` (`0x00f6401a`, `0`, `0`) |
| 9 | `sre` | `+0xd0` | `0x18` | `0x325ec80..0x325f8a5` (`3,109 B`), `0x32e36c0..0x32e3ede` (`2,078 B`) | `BTreeSet<User>` (`User = [u8; 20]`); deduplicated & sorted ascending; each `User` accepts 20-B `bin`, 40-hex `str` (optional lowercase `"0x"` only; `"0X"` rejected), or 20-element `u8` seq | empty |
| 10 | `vpv` | `+0x80` | `0x20` | `0x32b7490..0x32b7ca9` (`2,073 B`), `0x3101700..0x3102b90` (`5,264 B`) | `Map<CValidator, PublisherVisorVersionReport>`; `PublisherVisorVersionReport { version: Option<[u8; 20]>, time: NaiveDateTime }` (`version` optional default `None`, `time` required) | empty |
| 11 | `aci` | `+0xc0` | `0x08` | `0x45a9070..0x45a9100`, `0x33cb6f0..0x33cba4e` (`862 B`) | `NonZeroU64`; rejects `0` and negatives | `1_000` (`0x3e8`) |

## Verified Wire-Format Subtleties

1. **Map keys, variant identifiers & unknown fields**: `ExchangeMisc::FieldVisitor` accepts UTF-8 strings, byte arrays (`bin`), and unsigned integer field indices `0..11` (indices `>= 12` and unknown names—including invalid UTF-8 byte keys via `visit_bytes`—are skipped via `IgnoredAny` `0x31d5e50` including nested containers and all `fixext`/`ext` markers). All signed integer markers (`FixNeg`, `I8..I64`, even `>= 0`) are rejected by `FieldVisitor`/`VariantVisitor` via `visit_i64` (`invalid type: integer \`<v>\`, expected field/variant identifier`). Duplicate field checks fire **before** decoding the duplicate value (`Syntax("duplicate field `<name>`")`).
2. **Sequence form**: Accepts lengths `2..=12` (filling omitted tail defaults), rejects lengths `0..=1` with `Syntax("invalid length N, expected struct ExchangeMisc with 12 elements")`, and rejects lengths `>= 13` with `LengthMismatch(12)`.
3. **Scalar vs `deserialize_any` errors & float formatting**: Typed scalar decoders (`bool`, `usize`/`u64`/`NonZeroU64`, `f64`) report `Syntax` on wrong scalar types (`nil`, `bool`, `int`, `float`) and `TypeMismatch([m0, m1])` on non-scalar markers (`str`, `bin`, `arr`, `map`, `ext`, `0xc1`), where only `FixPos`/`FixMap`/`FixArray`/`FixStr`/`FixNeg` define `m1` (unit markers leave `m1` as padding). Finite floats in error messages use `Display` (no scientific notation) with `.0` appended when no decimal point is present (`WithDecimalPoint`).
4. **Integer/`f32` widening in `sgd`**: `0x3423120` (jump table `0x77b6c8`) widens `f32` (`0xca`) and integer markers to `f64` via 32-bit `cvtss2sd`/`cvtsi2sd` before invoking `Duration` validation. Because `tools/x86_115.py` intentionally models 64-bit `cvtsi2sd` only, `f64`/`nil`/type-error vectors are emulated live while `f32`/integer widening is statically verified from `0x3423120` (`0x77b6c8`) and covered by a dedicated Rust unit test.
5. **Recursion depth**: Entering any map, array, or `Ext` newtype struct decrements `depth: u16` (except 1-entry unit-enum maps inlined in `0x2f396c0`/`0x2f3d6a0`); reaching `0` returns `DepthLimitExceeded` without consuming the container body.

## Verification Artifacts

- `verify.py`: Self-contained offline verifier (refuses `-O` / `not __debug__`, enforces strict `bool`/`str` `require()`, hooks only `malloc`/`realloc`/`free` GOT slots and `memcpy`/`memmove`/`memcmp`/`bcmp`). Checks:
  - Target binary SHA-256 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
  - Exact `.eh_frame` FDE bounds `[start, end)` for all 39 functions in the `0x31050e0` decode graph
  - Constant `1971-01-01T00:00:00` at `0x464984`
  - Live `#115` offline emulation of **167 vectors** (`52` `Ok`, `115` `Err`) matched field-by-field and cursor-by-cursor against `vectors.jsonl`, plus full `OUT=0xAA` poison-invariance verification across all 167 vectors
  - **10 non-vacuous 1-byte surgical ELF mutants** across `0x31050e0` and `0x46f3cb0` (each original instruction verified against GNU `objdump`)
  - **12 isolated Rust mutation controls** run in a temporary directory copy of `src/node115-assets` (`--offline --locked`), asserting `rc == 101` and `"test result: FAILED."` on every mutant
- `vectors.jsonl`: 167 deterministic `#115`-emulated input/output records.
- `offline.log`: Verbatim output of `python3 -Bu research/work-items/RE-004-i3908-exchange-misc-decoder-115/verify.py --check`.
- `MANIFEST.sha256`: SHA-256 digests of `README.md`, `offline.log`, `vectors.jsonl`, and `verify.py`.

## Reproduction

```bash
python3 -Bu research/work-items/RE-004-i3908-exchange-misc-decoder-115/verify.py --check \
  | diff -u research/work-items/RE-004-i3908-exchange-misc-decoder-115/offline.log -
(cd research/work-items/RE-004-i3908-exchange-misc-decoder-115 && shasum -a 256 -c MANIFEST.sha256)
cargo test --manifest-path src/node115-assets/Cargo.toml --offline --locked
cargo test --manifest-path src/node115-assets/Cargo.toml --offline --locked --release --test exchange_misc_decoder_115
cargo clippy --manifest-path src/node115-assets/Cargo.toml --offline --locked --no-deps --all-targets
cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```

*(Note: under plain `--release` without `-C overflow-checks=on`, pre-existing untouched `tests/pdi_collect.rs` has two `#[should_panic]` debug-overflow checks that do not panic in release mode; `tests/exchange_misc_decoder_115.rs` (`2/2`) and all other 20 non-empty suites (`21/22` non-empty suites, `73/75` tests) pass under plain `--release`, and all `22/22` non-empty suites / `75/75` tests pass in debug mode and under `RUSTFLAGS="-C overflow-checks=on" --release`.)*
