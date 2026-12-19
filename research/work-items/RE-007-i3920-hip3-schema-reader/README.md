# RE-007 #3920: what the #115 `Hip3Schema` reader does with a malformed `schema` record on reload

- Component ID: `dex-registry`
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: origin/main `e411cbc8f4` (rebased before landing)
- Claim status: observation for every oracle row (the reader was run from
  the binary's bytes); inference for the serde names used below
  (`#[serde(default)]`, alias, `IgnoredAny`), which describe the observed
  behavior and are not read from symbols
- Scope included: the rmp-serde `Hip3Schema` reader FDE
  `[0x1af49d0, 0x1af7887)` (11,959 bytes) and everything it calls: field
  visitor `0x2b94b40`, string, address, option, `L1Map` and sub-deployer
  readers, serde error formatting, drop glue. Excluded: the JSON reader
  copies, the `Main`/`Hip3` envelope around this record, the other two
  copies of this reader, and the input forms listed under limitations.

## Question

Issue #3920 asks for vectors on a malformed schema at reload. When node #115
reloads one HIP-3 `schema` record from MessagePack, which inputs are accepted,
what record results, which error is returned, and how many input bytes are
consumed before it returns?

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3920-hip3-schema-reader/verify.py --check
python3 -B research/work-items/RE-007-i3920-hip3-schema-reader/verify.py --self-test
(cd src/dex-registry && cargo +1.95.0 test --offline --locked --test hip3_schema_reader_emulated)
```

`verify.py` checks the target SHA-256 (through `tools/x86_115.py`) and the
exact FDE extent, builds 1,792 inputs, runs the reader on each and compares
with [oracle.tsv](oracle.tsv) (`--write` regenerates it). The binary is never
executed. Every direct call into `.text` is interpreted from the binary's
bytes; only the jemalloc entry points (`_rjem_malloc` 0x6355830,
`_rjem_sdallocx` 0x635de30, `_rjem_realloc` 0x635a7a0, `_rjem_calloc`
0x6355900, checked against GOT slots 0x64df480/0x64df4a0/0x64df588/0x64df598)
and the libc imports memcpy/memmove/memset/bcmp/memcmp are Python stubs. The
allocator stub checks every free against its allocation size, and each run
checks that the live allocations afterwards are exactly the buffers the
returned record or error owns, so no path leaks or double-frees. Output of
all three commands: [offline.log](offline.log), about 25 s in total.

Call set-up: `rdi` = result slot, `rsi` = rmp-serde
`Deserializer<ReadRefReader<[u8]>>` with `+0x10` slice pointer, `+0x18`
remaining length, `+0x20` = 1 (no peeked marker), `+0x22` depth budget 1024.

## Evidence

Result layout (observed): word 0 = `0x8000000000000000` marks `Err`, with the
`rmp_serde::decode::Error` variant byte at `+0x8`. Otherwise the 0xb0-byte
record is `name` String `+0x00`, `full_name` String `+0x18`,
`asset_to_oi_cap` `L1Map` ring `(cap, ptr, head, len)` of 16-byte slots
`+0x30`, `sub_deployers` `L1Map` ring of 32-byte slots `+0x50` (action byte
`+0`, `BTreeSet<Address>` `+8`), `deployer` `+0x70`, `oracle_updater`
tag `+0x84` / address `+0x85`, `fee_recipient` tag `+0x99` / address `+0x9a`.

Error rows by variant: 0 `InvalidMarkerRead` 123, 1 `InvalidDataRead` 1,334,
2 `TypeMismatch` 2, 4 `LengthMismatch` 3, 6 `Syntax` 218, 7 `Utf8Error` 1;
111 rows decode.

Findings (all observed in `oracle.tsv`):

| Input | #115 result |
| --- | --- |
| map without `name`, `full_name` or `deployer` | `missing field `<name>``, checked in that order after the whole map is read |
| map without `oracle_updater`, `fee_recipient`, `asset_to_oi_cap`, `sub_deployers` | accepted: `None`, `None`, empty, empty |
| array of 0..4 elements | `invalid length n, expected struct Hip3Schema with 7 elements` |
| array of 5 or 6 elements | accepted; the missing trailing maps are empty |
| array of 8 or 9 elements | `LengthMismatch(7)` after the seventh element; the rest is not read |
| a field twice, by name, by index, or `fee_recipient` + `override_fee_recipient` | `duplicate field `<name>``, returned right after the second key |
| unknown string or byte-string key, integer key 7 or 200, `Name`, `nam` | value skipped, record accepted |
| integer key 0..=6 | selects the field with that index |
| nil, bool, negative, float, array or map key | `invalid type: ..., expected field identifier` |
| string field from a byte array | accepted if UTF-8, else `invalid value: byte array, expected a string` |
| string field with invalid UTF-8 | `Utf8Error { valid_up_to: 0, error_len: Some(1) }` |
| address: 40 hex digits with or without `0x`, upper case, 20-byte bin, array of 20 u8 | accepted |
| address: `0X` prefix, 39 or 42 digits, empty, bin/array of 19 or 21 | `invalid length n, expected a (both 0x-prefixed or not) hex string or byte array containing 20 bytes`; `n` is the length after a `0x` is stripped |
| address with a bad digit | `invalid hex character: c, at i`, `i` counted in the whole string |
| `asset_to_oi_cap`, `sub_deployers` | a map or a sequence of 2-tuples; keys stored sorted; a repeated key returns `duplicate key` after its value |
| `asset_to_oi_cap` key: string, array | `TypeMismatch` on the marker; negative `invalid value: integer `-1`, expected usize` |
| `asset_to_oi_cap` value: negative | `invalid value -5 for NtlPriv when visiting i64` |
| sub-deployer action `setFeeScale` | accepted as `setDeployerFees` (tag 17); `setDeployerFees` + `setFeeScale` is `duplicate key` |
| unknown action | `unknown variant `foo`, expected one of` the 16 outer names, `setFeeScale` included, then `hip3Star` |
| repeated address in one set | collapsed |
| input ends at a marker / inside a fixed payload or length / inside string bytes | variant 0 / variant 1 with "failed to fill whole buffer" (the partial payload is consumed) / variant 1 with a bare `UnexpectedEof` (the string bytes are not consumed) |
| bytes after a complete record | not read |

`setFeeScale` is a second spelling of `setDeployerFees` that the reader
accepts and the writer (`Hip3DeployAction::wire_name`) never emits. The
sub-deployer order of the decoded ring (`hip3Star` actions after the others)
agrees with the `Ord` of `Hip3DeployAction` in the crate.

## Implementation and comparison

`src/dex-registry/src/schema_reader.rs` adds `read_hip3_schema(&[u8])`, which
returns the decoded `Hip3Schema` or a `ReadError` by rmp-serde variant, and the
consumed byte count. It is written from the table above and from the oracle,
not from rmp-serde or serde source. Forms the packet did not run return
`ReadError::Unmodeled`; no oracle row reaches it.
`src/dex-registry/tests/hip3_schema_reader_emulated.rs` replays all 1,792 rows
(result text and consumed count must both match), checks that each rule above
has a row, and rejects five altered models (optional fields required, no
excess check, no `setFeeScale` alias, case-insensitive keys, mandatory `0x`).

Target corruption controls (`--self-test`, 336 non-truncation rows each):
five single-byte code patches in the reader (Ok-tag test after the name read
at `0x1af4c71`, `invalid_length(1)` argument at `0x1af5673`, short-array test
at `0x1af647d`, missing-field name length at `0x1af5ed5`, duplicate-field
name length at `0x1af728d`). Each changes 1 to 110 rows.

## Results and limitations

- Behavior: the reload outcome of a malformed `schema` record is established
  for the 1,792 inputs: required and defaulted fields, duplicates, the alias,
  short and long arrays, wrong types in every field, bad addresses, malformed
  OI-cap and sub-deployer tables, and every truncation of two full records.
- Not covered: the `Main`/`Hip3` envelope and the `limits`/`state` siblings;
  create-twice and DEX-limit vectors; f32 values (the interpreter does not
  decode the conversion at `0x43fc175`); ext types other than `fixext1`;
  integer or empty-map action keys, an array action, non-u8 address array
  elements, a non-empty array for an `NtlPriv`; depth-limit errors.
- No byte window, no identity credit, no gate change.
- Next question: run the `Main`/`Hip3` envelope reader that calls this one
  (`MainOrHip3`, `0x1e14ba0` family) on the same malformed records and check
  that the error is passed up unchanged.
