# RE-007 #3920: what the #115 `MainOrHip3` reader does with a malformed per-DEX record on reload

- Component ID: `dex-registry`
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: origin/main `7fc43b933f`
- Claim status: observation for every oracle row (the reader was run from
  the binary's bytes) and for the static disassembly checks in `verify.py`
  (`0x3423120` jump table `0x77b6c8`, `.rodata` sign masks `0x456510`/
  `0x4559c0`/`0x450180`, and the 18 `cvtss2sd` sites); inference for the serde
  vocabulary used below (`#[serde(default)]`, `Option`, `PairMap`), which
  describes the observed behavior and is not read from symbols. The writer
  layouts in the `writer-*` rows are the dex-registry crate encoders, not a
  run of the #115 writer (see limitations).
- Scope included: the rmp-serde `MainOrHip3` enum reader FDE
  `[0x17b9270, 0x17b9505)` (661 bytes), the `MainOrHip3` variant identifier
  reader FDE `[0x1b51f00, 0x1b525e9)` (1,769 bytes), the `Hip3`
  struct-variant visitor FDE `[0x1c31270, 0x1c34292)` (12,322 bytes, called
  at `0x17b937b`), the `Main` visitor FDE `[0x1a568d0, 0x1a5901f)` (10,063
  bytes, called at `0x17b93bf`), the `f64` reader FDE `[0x3423120, 0x34233b4)`
  (660 bytes, jump table `0x77b6c8`), and everything they call: the
  `Hip3Schema` reader `0x1af49d0` (packet RE-007-i3920-hip3-schema-reader),
  the `limits`, `state`, backstop, `ss`, `df` and `Main` field readers,
  chrono's `NaiveDateTime` parser, serde error formatting, IndexMap/hashbrown/
  B-tree builders and drop glue.
  Excluded: the JSON reader copies (`0x1e14ba0` family), the other copies of
  this reader, and depth-limit errors.

## Question

Issue #3920 asks what happens to a malformed per-DEX record on reload, with
the `Main`/`Hip3` envelope and the `limits`/`state` records still open after
the `schema` reader packet. When node #115 reloads one `MainOrHip3` value from
MessagePack, which inputs are accepted, what record results, which error is
returned and how many input bytes are consumed? Does a record laid out the way
the writer `0x2bc2700` lays it out read back?

## Reproduce

```sh
python3 -OB research/work-items/RE-007-i3920-dex-metadata-reader/verify.py --check
python3 -OB research/work-items/RE-007-i3920-dex-metadata-reader/verify.py --self-test
cargo test --manifest-path src/dex-registry/Cargo.toml --offline --locked --test dex_metadata_reader_emulated
cargo test --manifest-path src/dex-registry/Cargo.toml --offline --locked --test hip3_schema_reader_emulated
```

`verify.py` checks the target SHA-256 (through `tools/x86_115.py`), all five
FDE extents (`0x17b9270`, `0x1c31270`, `0x1a568d0`, `0x1b51f00`, `0x3423120`),
the two variant-visitor call sites, the bytes of every `%fs` site below, the
33-entry `0x3423120` jump table at `0x77b6c8`, the three `.rodata` sign-copy
masks (`0x456510`, `0x4559c0`, `0x450180`), and the 18 `cvtss2sd` sites; it
then builds 2,207 inputs, runs the reader on each and compares with
[oracle.tsv](oracle.tsv) (`--write` regenerates it). The binary is never
executed. It reuses the interpreter set-up of
`research/work-items/RE-007-i3920-hip3-schema-reader/verify.py` (imported):
every direct call into `.text` is interpreted from the binary's bytes; only
the jemalloc entry points and libc memcpy/memmove/memset/bcmp/memcmp are
Python stubs, every free is checked against its allocation size, and after
each run the live allocations must be exactly the buffers the returned record
owns (strings, rings, IndexMap entry vectors and index tables, B-tree leaves,
the 0xb0-byte boxed schema) or the error owns. Output: [offline.log](offline.log).

Thread-local access (packet-local, no tool change): `RandomState::new` for
the IndexMaps reads its keys through `%fs` at fifteen sites in five FDEs
(`0x1879457`/`0x1879463` in `[0x1879450, 0x187948c)`, `0x2b51e44`/`e4b`/`e4f`
in `[0x2b51e00, 0x2b5224c)`, `0x2b52283`/`290`/`295`/`29f` in
`[0x2b52250, 0x2b52616)`, `0x2b52d84`/`d8b`/`d8f` in `[0x2b52d40, 0x2b5311f)`,
`0x2b55a81`/`a8e`/`a94` in `[0x2b55a50, 0x2b55e99)`).
The interpreter has no segment base, so the `0x64` prefix byte of each is
replaced with the ignored `0x2e` prefix and the `%fs` base is taken as 0:
`%fs:0` reads 0 and the 0x20 bytes at `-0x450` are a packet buffer holding
k0, k1 and the initialized flag 1. Any access outside that buffer halts.
The keys only seed hashing; entry order is insertion order.

Call set-up: `rdi` = result slot, `rsi` = rmp-serde
`Deserializer<ReadRefReader<[u8]>>` (`+0x10` slice pointer, `+0x18`
remaining length, `+0x20` = 1, `+0x22` depth budget 1024), `rdx` = 0.

## Evidence

Result layout (observed): word 0 `0x8000000000000001` is `Err` (variant byte
`+0x8`), `0x8000000000000000` is `Main`, anything else is `Hip3`.
`Hip3`: backstop `user_to_deposit` IndexMap `+0x00` (entries 40 bytes: hash,
deposit `+8`, address `+16`), `df` IndexMap `+0x48` (entries 48 bytes: `fs`
f64 `+0`, `gm` `+8`, `lct` `+16` with date word 0 for `None`, key `+40`),
`ss` `+0x90` (`0x8000000000000001` = `None`; `as` ring of 22-byte slots, flag
byte `r` = 2 for a nil entry; `mes` ring `+0xb0`), `n_reserve_deployments_used`
`+0xd0`, `last_settlement_time` `+0xd8` and `deploy_time` `+0xe4` (chrono
date word, seconds, nanoseconds), `disabled_state` `+0xf0`, `m` `+0xf1`,
limits `+0xf8` (`daily_px_range` first, then the other five in wire order),
boxed schema pointer `+0x128`. `Main`: `asset_to_recent_oi` ring `+0x08`,
`override_max_oi_per_second` ring `+0x28`, guard `bucket_millis` `+0x48`,
`last_bucket` `+0x50`, open-interest B-tree set `+0x58`. This matches the
writer offsets in `dex-registry-main-hip3-state-codec-115`.

Rows: 219 decode to `Hip3`, 27 to `Main`; errors by variant 0: 170, 1: 1,036,
2: 122, 4: 23, 6: 577, 7: 33 (2,207 total).

Findings (all observed in `oracle.tsv`, plus static disassembly of `0x3423120`
and the 17 `visit_f32` stubs for `0xca`/32-bit int->`f64`):

| Input | #115 result |
| --- | --- |
| map of one entry (fixmap, map16 or map32), key `Hip3`/`Main` as string or byte string, or unsigned index 1/0 | the variant is read |
| map of 0 or 2 entries | `LengthMismatch(len)` after the length |
| bare string/bytes `Hip3`/`Main` or bare unsigned variant index `0`/`1` (`0x17b943d`/`0x17b94be`) | `invalid type: unit variant, expected struct variant` |
| variant key as map or signed integer (`0xd0..=0xd3`, `0xe0..=0xff`) | `invalid type: map` / `integer`, `expected variant identifier` |
| other key name (`hip3`, `Foo`, empty) | `unknown variant `x`, expected `Main` or `Hip3`` |
| key index 2, `1<<32`, `u64::MAX`, top-level integer 5 | `invalid value: integer `n`, expected variant index 0 <= i < 2` |
| reserved marker `0xc1` anywhere | `TypeMismatch { marker: 0xc1 }` on the marker byte alone |
| extension headers (`0xd4..=0xd8`, `0xc7..=0xc9`) | length consumed on `0xc7..=0xc9` only; visitors that reject newtype structs return `invalid type: newtype struct` without reading type/payload; `IgnoredAny` (`skip`) reads 1-byte type (`InvalidDataRead { message: true }` on EOF) and `len` payload bytes (`InvalidDataRead { message: false }` on short data); `User`/`Address` newtype structs enter `Ext` as `(i8, &[u8])` (`fixed(1)` signed type: negative returns `invalid value: integer `ty`, expected u8` without reading payload; non-negative reads `data(len)` and returns `invalid type: byte array, expected u8`) |
| large integral floats (`|v| >= 2^53`, e.g. `1e23`, `1e30`, `f64::MAX`, `f32::MAX as f64`) | formatted with shortest decimal + `.0` (`{v}.0`), not binary-expansion `{v:.1}` |
| invalid UTF-8 `Str` (`0xa0..=0xbf`, `0xd9..=0xdb`) | `ReadError::Utf8` (`err7`) across all visitors except `IgnoredAny` and struct-map field keys (where invalid UTF-8 keys are ignored) and direct scalar reads (which reject on marker alone with `err2`) |
| signed field key in struct map (`0xd0..=0xd3`) | `invalid type: integer `n`, expected field identifier` (not accepted as a field index) |
| `Hip3` array of 0..2 elements | `invalid length n, expected struct variant MainOrHip3::Hip3 with 6 elements` |
| `Hip3` array of 3, 4 or 5 elements | accepted; backstop and `df` empty, `ss` `None` |
| `Hip3` array of 7 | `LengthMismatch(6)` |
| `Hip3` map without `limits`, `schema` or `state` | `missing field`, checked in that order after the whole map |
| a `Hip3` field twice (by name or index) | `duplicate field`, right after the second key |
| `limits` | all six required; `daily_px_range` 0 or negative is `invalid value: integer `0`, expected a nonzero u64`; non-numeric markers (`0x80..=0xbf`, `0xc1`, `0xc4..=0xc9`, `0xd4..=0xdf`) are `TypeMismatch` on the marker alone; a `bin` of >= 6 bytes decodes via `BytesSeq` (`b[4] == 0` checked before length 6; trailing bytes ignored) |
| boxed `schema` from empty `bin` | `invalid length 0, expected struct Hip3Schema with 7 elements` (non-empty `bin` rejects byte 0 as `expected a string`; direct `0x1af49d0` rejects any `bin` as `byte array`) |
| `state` | only `last_settlement_time` required; `deploy_time` defaults to `1970-01-01T00:00:00`, others to 0/`Na`/false; array of 1 accepted, of 6 `LengthMismatch(5)`; `m` (`bool`) rejects string/bin/array/map/ext/reserved on marker alone (`err2`) |
| `disabled_state` & `gm` | string, bytes, unsigned index, or 1-entry map `{name/bytes/index: nil}`; non-1 map is `LengthMismatch(n)`; non-nil value in 1-entry map is `TypeMismatch` on the marker alone (`0x00` for `FixPos`, `0xe0` for `FixNeg`); signed integer is `expected variant identifier` |
| time string | `Y-m-dTH:M:S[.f]`; one-digit fields, `+`/`-` years, leap second 60 (stored as 59 s + 1e9 ns), more than nine fraction digits (truncated) accepted; invalid UTF-8 is `err7`; non-string types are `invalid type: ..., expected a formatted date and time string` |
| backstop | a struct with one required field `user_to_deposit`; a sequence of pairs kept in input order; empty `bin` accepted as empty, non-empty `bin` rejected; tuple element `bin` gives `invalid length 0` (empty) or `expected tuple struct User`; `NtlPriv` accepts 1- or 2-element sequences `(u64, IgnoredAny)` and rejects >= 3 with `LengthMismatch(2)` |
| `ss` | nil is `None`, empty array/map/bin is an empty state; `as` and `mes` are sorted `L1Map`s (`mes` uses `usize` for both key and value); `as` entries nil, `{r, b}` or empty `bin` (non-empty `bin` rejects byte 0 as `expected a boolean`) |
| `df` | sequence of pairs in input order, key `usize`; value needs `df` and (in an array) `lct`; `fee_state` from non-empty `bin` fails on `expected struct Hip3DeployerFee`, `fee` from 1-byte `bin` gives `invalid length 1` and >= 2 bytes gives `expected enum GrowthMode`; `fs` (`0x3423120`, jump table `0x77b6c8`) accepts `f64`, `f32` (sign-preserving via `0x456510`/`0x4559c0`/`0x450180`), and all unsigned/signed integer markers, rejects `nil`/`bool` with `invalid type` and all other markers with `err2` |
| `Main` | all four fields required; `asset_to_recent_oi` values are `NtliPriv` (rejecting `u64 > i64::MAX`, accepting 1- or 2-element sequences `(i64, IgnoredAny)` and returning `LengthMismatch(2)` for >= 3); `override_max_oi_per_second` values are `NtlPriv`; `bucket_millis` 0 is `expected a nonzero u64`; `guard` from `bin` of >= 2 bytes decodes `(b[0], b[1])` ignoring trailing bytes; open-interest set accepts empty `bin` and rejects non-empty `bin` with `expected tuple struct Perp` |
| `sub_deployers` action (`schema_reader`) | outer enum has 16 variant indices (`0..=14` unit variants, `15` `hip3Star` newtype variant, `setFeeScale` alias), accepting bare string/bytes/index or 1-entry map (`{unit: nil}` or `{hip3Star: inner}`); `address` array accepts any integer marker in `0..=255` |
| bytes after a complete record | not read |

Writer layout (rows `writer-*`, inputs equal to the dex-registry encoders,
checked by the Rust test). The #115 writer `0x2bc2700` omits the backstop
when `value+0x30 == 0`, `ss` when `None` and `df` when `value+0x78 == 0`, and
counts only what it writes (`dex-registry-main-hip3-state-codec-115`). The
`ss` writers omit an empty `as` or `mes`, and the approved-user writer
`0x2bc5410` writes only the flags that are set (`schema.rs`). In the map
layout every one of the 26 `writer-map-*` records reads back. In the array
layout positions are lost:

| Array-layout record | #115 reload |
| --- | --- |
| backstop, `ss`, `df` all present, or only the trailing ones absent (`000`, `100`, `110`, `111`) | accepted |
| backstop empty, `df` present (`001`, `101`) | `df` read as the backstop: `invalid type: integer `49`, expected a tuple of size 2` |
| backstop empty, `ss` present (`010`, `011`) | `ss` read as the backstop: `invalid type: unit value, expected u64 for NtlPriv` |
| approved user `{r: false, b: true}` | reads back as `{r: true, b: false}` (silent) |
| `ss` with only `mes` | `mes` read as `as`: `invalid type: integer `3`, expected a ... hex string ...` |

## Implementation and comparison

`src/dex-registry/src/metadata_reader.rs` and
`src/dex-registry/src/schema_reader.rs` close every `ReadError::Unmodeled`
branch across all 256 MessagePack markers (`0x00..=0xff`) and all reachable
visitor paths (`ReadError::Unmodeled` remains declared on the public enum for
backwards compatibility, with zero construction sites).

`src/dex-registry/tests/dex_metadata_reader_emulated.rs`:
- replays all 2,207 rows (result text and consumed count must both match);
- checks that the crate encoders (`DexMetadata`, `Hip3Limits`,
  `Hip3Schema`, `Hip3State`, `Hip3StarState`) produce exactly the 52
  `writer-*` inputs, and asserts the round-trip table above;
- checks that each rule above has a row and rejects fourteen altered models.

Unit tests in `metadata_reader.rs` and `schema_reader.rs` additionally verify
an exhaustive 256-marker sweep at every grammar position (zero
`ReadError::Unmodeled` on any marker), all `f32`/32-bit integer-to-`f64`
conversions and `visit_f32` rejections grounded in `0x3423120` and the 17
`cvtss2sd` stubs, and boundary round-trips.

Target corruption controls (`--self-test`, 1,018 non-truncation rows each):
envelope map-length test `0x17b92d0` (970 rows change), `Hip3` third-element
test `0x1c329e4` (6), fourth-element test `0x1c336f5` (10), missing-field
`state` name length `0x1c32e0e` (1), duplicate-field backstop name length
`0x1c33c59` (2).

## Results and limitations

- Behavior: the reload outcome of a `Main`/`Hip3` record is established for
  all 2,207 emulated inputs (including every truncation of three full records
  and 557 newly emulated vectors covering the formerly unmodeled branches),
  plus static disassembly verification of `0x3423120` (`f32` and 32-bit
  integer-to-`f64` conversion) and 17 `visit_f32` `cvtss2sd` rejection stubs.
- Array-layout round trip: whether #115 persists these records with the
  array layout (writer flag `+0x1b` = 0) is not established here; if it does,
  the failures above apply. The `writer-*` inputs are the crate
  encoders; the backstop and `df` payloads in them are built in the test
  because the crate has no writer for those records. The writer field
  omission rules are taken from the cited packets.
- Not covered: create-twice and DEX-limit vectors, deploy-action integration,
  depth-limit errors (`1024` nesting counter at `de+0x22`), and direct
  emulation of `cvtss2sd`/32-bit `cvtsi2sd` (not modeled in `tools/x86_115.py`;
  grounded statically from `[0x3423120, 0x34233b4)`, `0x77b6c8`, `.rodata`
  `0x456510`/`0x4559c0`/`0x450180`, and the 18 `cvtss2sd` sites).
- No byte window, no identity credit, no gate change.
