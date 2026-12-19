# RE-007 #3920: how a reloaded HIP-3 `schema` record maps its keys

- Component ID: `dex-registry`
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: origin/main `330a1f9c11` (rebased before landing)
- Claim status: observation for the visitor outputs, the field names and
  the alias; inference for the JSON label of the two Ok-tag-0 copies
- Scope included: the five field-identifier visitors of the HIP-3 `schema`
  record (`Hip3Schema`). Excluded: the record readers that call them
  (`any_inner` rows `0x1af49d0` and its copies), value decoders, and the
  `visit_u64`/`visit_bytes` paths, which are inlined into those readers and
  not run here.

## Question

Issue #3920 asks for vectors on a malformed schema at reload. The first
step of every reload of a `schema` record is the key: which names select a
field, and what happens to a key the reader does not know?

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3920-hip3-schema-field-visitors/verify.py --check
python3 -B research/work-items/RE-007-i3920-hip3-schema-field-visitors/verify.py --self-test
(cd src/dex-registry && cargo +1.95.0 test --offline --locked --test hip3_schema_field_emulated)
```

`verify.py` checks the target SHA-256 and the FDE extents, runs each visitor
from its own bytes in `tools/x86_115.py` (the binary is never executed) and
compares the result with [oracle.tsv](oracle.tsv). `--write` regenerates it.
Output of all three commands: [offline.log](offline.log).

## Evidence

The five bodies are complete `.eh_frame` FDEs of 344 bytes each, and each
`(start, end)` is asserted by `verify.py`:

| FDE | Ok byte 0 | Caller |
| --- | --- | --- |
| `[0x2b949e0, 0x2b94b38)` | `0x00` | `0x1f69cb3` in FDE `0x1f69af0` |
| `[0x2b94b40, 0x2b94c98)` | `0x09` | `0x1af5425` in FDE `0x1af49d0`, the rmp-serde `Hip3Schema` reader of the decode9 attribution |
| `[0x443fe60, 0x443ffb8)` | `0x00` | `0x3ffbdb4` in FDE `0x3ffbbf0` |
| `[0x443ffc0, 0x4440118)` | `0x09` | not traced |
| `[0x5469cd0, 0x5469e28)` | `0x09` | not traced |

Each body subtracts 4 from the length, bounds it at `0x12` and jumps through
a 19-entry table (`0x6074bc`, `0x607508`, `0x7cc140`, `0x7cc18c`,
`0x925838`), so only lengths 4 to 22 reach a compare. The compares are
immediates (`cmpl $0x656d616e` for `name`, overlapping `movabs`/`xor` pairs for
the longer names) and, for the 22-byte name, two `pcmpeqb` loads of
`0x454390` (`override_fee_rec`) and `0x452ab0` (`de_fee_recipient`) at offsets
0 and 6. Byte 1 of the result is the field index. No body calls anything or
has an error path.

Observations over 1,102 inputs x 5 visitors (5,510 runs, all agree on the
index):

| Index | Name |
| ---: | --- |
| 0 | `name` |
| 1 | `full_name` |
| 2 | `deployer` |
| 3 | `oracle_updater` |
| 4 | `fee_recipient`, `override_fee_recipient` |
| 5 | `asset_to_oi_cap` |
| 6 | `sub_deployers` |
| 7 | every other input (1,094 vectors) |

- A second name selects `fee_recipient`: `override_fee_recipient`. The
  binary never holds those 22 bytes contiguously, only as the two
  overlapping constants above. The writer `[0x2bc17c0, 0x2bc1bd5)` loads
  `fee_recipient` from `0x60c417`, so the reader accepts a key the writer
  never produces (a serde alias, by inference).
- An unknown key is not an error. Index 7 is the ignore arm. Case changes,
  missing or extra bytes, `-` for `_`, camelCase and every one-byte flip
  of a name all give 7.
- The inputs cover every proper prefix and suffix, every one-byte deletion,
  three bit flips at each position, five one-byte extensions on each side,
  all lengths 0 to 31 of `a` and of NUL, same-length decoys built from the
  other names, two-byte UTF-8 at each name length and 400 seeded random
  names.

Inference: byte 0 is the Ok discriminant of the caller's `Result`. The
rmp-serde copy has 9, the niche after the error variants. The caller of
`0x2b949e0` reads the key as a string through slot `0x64e08f8` and tests
byte 0 against 1 for `Err`, consistent with serde_json; this packet does not
prove that type.

## Implementation and comparison

`src/dex-registry/src/schema.rs` gains `Hip3SchemaField::from_name` and
`visitor_result_word(FieldVisitorMode)`. The test
`src/dex-registry/tests/hip3_schema_field_emulated.rs` replays every cell of
the oracle (5,510 words), checks that exactly the eight names above select a
field, and rejects three altered models (case-insensitive, no alias, prefix
match).

Target corruption controls (`--self-test`): 12 single-byte code patches
(name immediates, field indices, Ok byte, length bias and bound, sret base,
alias mask compare) across all five bodies and 3 read-only data patches (both
alias constants, one jump-table entry). Each changes at least one row.

## Results and limitations

- Behavior: key admission of the `schema` record on reload is established for
  all five copies. It does not cover value decoding, missing or duplicate
  fields, wrong array lengths or the `Main`/`Hip3` envelope; those are in the
  readers that call these visitors.
- No byte window, no identity credit, no gate change.
- Next question: run the rmp-serde reader `0x1af49d0` on map- and
  array-form records with a missing field, a duplicate field and a short
  array, and replay the errors in Rust.
