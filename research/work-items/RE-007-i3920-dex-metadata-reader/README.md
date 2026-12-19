# RE-007 #3920: what the #115 `MainOrHip3` reader does with a malformed per-DEX record on reload

- Component ID: `dex-registry`
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: origin/main `9ec5f3d02e` (rebased before landing)
- Claim status: observation for every oracle row (the reader was run from
  the binary's bytes); inference for the serde vocabulary used below
  (`#[serde(default)]`, `Option`, `PairMap`), which describes the observed
  behavior and is not read from symbols. The writer layouts in the
  `writer-*` rows are the dex-registry crate encoders, not a run of the #115
  writer (see limitations).
- Scope included: the rmp-serde `MainOrHip3` enum reader FDE
  `[0x17b9270, 0x17b9505)` (661 bytes), the `Hip3` struct-variant visitor
  FDE `[0x1c31270, 0x1c34292)` (12,322 bytes, called at `0x17b937b`), the
  `Main` visitor `0x1a568d0` (called at `0x17b93bf`) and everything they
  call: the `Hip3Schema` reader `0x1af49d0` (packet
  RE-007-i3920-hip3-schema-reader), the `limits`, `state`, backstop, `ss`,
  `df` and `Main` field readers, chrono's `NaiveDateTime` parser, serde
  error formatting, IndexMap/hashbrown/B-tree builders and drop glue.
  Excluded: the JSON reader copies (`0x1e14ba0` family), the other copies of
  this reader, and the forms listed under limitations.

## Question

Issue #3920 asks what happens to a malformed per-DEX record on reload, with
the `Main`/`Hip3` envelope and the `limits`/`state` records still open after
the `schema` reader packet. When node #115 reloads one `MainOrHip3` value from
MessagePack, which inputs are accepted, what record results, which error is
returned and how many input bytes are consumed? Does a record laid out the way
the writer `0x2bc2700` lays it out read back?

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3920-dex-metadata-reader/verify.py --check
python3 -B research/work-items/RE-007-i3920-dex-metadata-reader/verify.py --self-test
(cd src/dex-registry && cargo +1.95.0 test --offline --locked --test dex_metadata_reader_emulated)
```

`verify.py` checks the target SHA-256 (through `tools/x86_115.py`), both FDE
extents, the two call sites and the bytes of every `%fs` site below, builds
1,650 inputs, runs the reader on each and compares with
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
the two IndexMaps reads its keys through `%fs` at twelve sites in four FDEs
(`0x1879457`/`0x1879463` in `[0x1879450, 0x187948c)`, `0x2b51e44`/`e4b`/`e4f`
in `[0x2b51e00, 0x2b5224c)`, `0x2b52283`/`290`/`295`/`29f` in
`[0x2b52250, 0x2b52616)`, `0x2b55a81`/`a8e`/`a94` in `[0x2b55a50, 0x2b55e99)`).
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

Rows: 129 decode to `Hip3`, 9 to `Main`; errors by variant 0: 170, 1: 1,020,
2: 13, 4: 10, 6: 299.

Findings (all observed in `oracle.tsv`):

| Input | #115 result |
| --- | --- |
| map of one entry (fixmap, map16 or map32), key `Hip3`/`Main` as string or byte string, or index 1/0 | the variant is read |
| map of 0 or 2 entries | `LengthMismatch(len)` after the length |
| bare string `Hip3`/`Main` | `invalid type: unit variant, expected struct variant` |
| other key name (`hip3`, `Foo`, empty) | `unknown variant `x`, expected `Main` or `Hip3`` |
| key index 2, top-level integer 5 | `invalid value: integer `n`, expected variant index 0 <= i < 2` |
| `Hip3` array of 0..2 elements | `invalid length n, expected struct variant MainOrHip3::Hip3 with 6 elements` |
| `Hip3` array of 3, 4 or 5 elements | accepted; backstop and `df` empty, `ss` `None` |
| `Hip3` array of 7 | `LengthMismatch(6)` |
| `Hip3` map without `limits`, `schema` or `state` | `missing field`, checked in that order after the whole map |
| a `Hip3` field twice (by name or index) | `duplicate field`, right after the second key |
| `limits` | all six required; `daily_px_range` 0 or negative is `invalid value: integer `0`, expected a nonzero u64`; string or array marker is `TypeMismatch` on the marker alone |
| `state` | only `last_settlement_time` required; `deploy_time` defaults to `1970-01-01T00:00:00`, others to 0/`Na`/false; array of 1 accepted, of 6 `LengthMismatch(5)` |
| `disabled_state` | `Na`, `UserDisabled`, `ValidatorDisabled`, `m`, index 0..3 or `{"Na": nil}`; `M` and others `unknown variant`; index 4 rejected |
| time string | `Y-m-dTH:M:S[.f]`; one-digit fields, `+`/`-` years, leap second 60 (stored as 59 s + 1e9 ns), more than nine fraction digits (truncated) accepted; a space separator or 5-digit unsigned year is `input contains invalid characters`, date only `premature end of input`, `Z` suffix `trailing input`, Feb 30 / hour 24 `input is out of range` |
| backstop | a struct with one required field `user_to_deposit`; a sequence of pairs kept in input order; a map is `invalid type: map, expected a sequenced map`; repeated address `duplicate key` |
| `ss` | nil is `None`, empty array/map is an empty state; `as` and `mes` are sorted `L1Map`s; `as` entries nil or `{r, b}` with both defaulted |
| `df` | sequence of pairs in input order, key `usize`; value needs `df` and (in an array) `lct`; `gm` `enabled`/`disabled`/`blocked` or index; NaN `fs` stored as is |
| `Main` | all four fields required; `bucket_millis` 0 is `expected a nonzero u64`; the set is sorted and deduplicated |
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

`src/dex-registry/src/metadata_reader.rs` adds `read_dex_metadata(&[u8])`,
returning the decoded `MetadataRead` (`Main` or `Hip3` with typed limits,
schema, state, backstop, `ss` and `df`) or a `ReadError`, and the consumed
byte count, plus `parse_stamp` for the time strings. It is written from the
table above and the oracle. Forms the packet did not run return
`ReadError::Unmodeled`; no oracle row reaches it. `schema_reader.rs` items
become `pub(crate)` for reuse, and its `NtlPriv` reader now takes a
non-empty sequence by reading its first element as `u64` (rows
`writer-array-ss-flags-*`; no `hip3-schema-reader` row changes).

`src/dex-registry/tests/dex_metadata_reader_emulated.rs`:
- replays all 1,650 rows (result text and consumed count must both match);
- checks that the crate encoders (`DexMetadata`, `Hip3Limits`,
  `Hip3Schema`, `Hip3State`, `Hip3StarState`) produce exactly the 52
  `writer-*` inputs, and asserts the round-trip table above;
- checks that each rule above has a row and rejects seven altered models.

Target corruption controls (`--self-test`, 461 non-truncation rows each):
envelope map-length test `0x17b92d0` (444 rows change), `Hip3` third-element
test `0x1c329e4` (6), fourth-element test `0x1c336f5` (10), missing-field
`state` name length `0x1c32e0e` (1), duplicate-field backstop name length
`0x1c33c59` (2).

## Results and limitations

- Behavior: the reload outcome of a malformed `Main`/`Hip3` record is
  established for the 1,650 inputs, including every truncation of three full
  records.
- Array-layout round trip: whether #115 persists these records with the
  array layout (writer flag `+0x1b` = 0) is not established here; if it does,
  the failures above apply. The `writer-*` inputs are the crate
  encoders; the backstop and `df` payloads in them are built in the test
  because the crate has no writer for those records. The writer field
  omission rules are taken from the cited packets.
- Not covered: create-twice and DEX-limit vectors and deploy-action
  integration; integer `fs` (the interpreter does not model the 32-bit
  integer-to-float conversion) and f32 values; ext types; map variant keys;
  a bare variant index; depth-limit errors.
- No byte window, no identity credit, no gate change.
