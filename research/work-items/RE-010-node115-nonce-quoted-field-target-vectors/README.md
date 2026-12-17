# RE-010 #3914: target-run vectors for the quoted nonce-key field (`quoted::read_key`)

- Component ID: `l1-shared` (issue #3914). This validates the `quoted-field` step of
  `RE-004-node115-nonce-key-decode` and the strict scanner of `RE-014-node115-json-string-scanner`.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: base `48ad76877`. No reference source is used.
- Claim status: the rows and patch controls are observations of the target bytes run in the shared
  interpreter. That `node115_nonce_key_decode::quoted::read_key` agrees on them is a measured result over
  the selected inputs, not a proof.
- Scope included: the field reader `0x1e3e180..0x1e3e2a3` (descriptor `{0, out, 20}`, as passed by the
  tuple reader at `0x1ddf4ff`), the strict scanner `0x5c56b60..0x5c56dcb` reached through slot
  `0x64e08f8` (RELATIVE), its word scan `0x5c567c0` and scalar tail `0x5c569e0`, the escape dispatcher
  `0x5c55f50`, the u-escape decoder `0x5c56110` (strict flag 1), the four-digit reader `0x5c571d0`, the
  error wrappers `0x5c56600`, `0x5c56660`, `0x5c566b0`, `0x5c56760`, `0x1d75420`, `0x1d77b20`,
  `fix_position` `0x2cf8390`, the visitor `0x26fa2a0` with the hex decoder `0x2eabce0`, and the vector
  growth code `0x141e080` (slot `0x64df688`) and `0x5c57df0`. All 18 entries are checked as exact FDE
  starts with the ends recorded in `verification.json`.
- Scope excluded (hooked, with recorded arguments): the line/column helper `0x5c56920`, the error box
  constructor behind slot `0x64e0b08`, `peek_invalid_type` `0x1d76fd0`, the visitor error constructors
  `0x2cf1300`/`0x2e31da0`, the allocator calls `0x141e0e0`/`0x5c57d00`, memcpy (GLOB_DAT `0x64df508`),
  dealloc slot `0x64df4a0` and the panic slots. Native error text, line/column values and allocation
  failure are not modelled.

## Question

`RE-004-node115-nonce-key-decode/quoted-field` derived `read_key` from operands and ran only Rust ("Only
source-built Rust runs"); RE-014 likewise states that it does not execute or emulate captured instructions.
Does `read_key` reproduce the original reader on JSON text, including whitespace, the opening-quote test,
scratch clearing, every escape and surrogate path, error codes and the cursor and scratch left after
each failure?

## Reproduce

From the repository root, offline. The ELF is read, never executed. Interpreter: the shared
`tools/x86_115.py` (standard library only). Rust 1.95.0.

```sh
python3 research/work-items/RE-010-node115-nonce-quoted-field-target-vectors/verify.py --rust
CARGO_TARGET_DIR=work/target/nonce-key-decode cargo +1.95.0 test --offline --locked --all-features --manifest-path src/node115-nonce-key-decode/Cargo.toml
cd src/node115-nonce-key-decode && cargo +1.95.0 clippy --offline --locked --all-features --all-targets -- -D warnings
```

`verify.py` checks the digest, the 18 FDE extents and four slot relocations, runs `0x1e3e180` for every
case and compares the result with `vectors.tsv` and `verification.json`. It then reruns all cases under
eleven one-byte code patches (four worker processes). `--rust` also runs the Rust test and four
corrupted-vector controls. A run takes about 8 s plus the Rust build.

## Harness

The deserializer record is laid out as observed in the reader: scratch `Vec<u8>` (capacity, pointer,
length) at `+0/+8/+0x10`, input pointer and length at `+0x18/+0x20` and the cursor at `+0x28`. The scanner
receives `de+0x18` as its reader and `de` as its scratch (`0x1e3e19a`, `0x1e3e214`). Every loader RELATIVE
slot value is installed before a run. Hook contracts:

- `0x5c56920(input, len, index)` records `index` and returns a nonzero line. The harness requires the
  input pointer and length to be the field's slice.
- Slot `0x64e0b08(&code, line, column)` records `code` and the last `index`. When `&code` is an
  unpositioned error box (line 0), as `fix_position` passes it, the re-wrapped error keeps its kind and
  takes the new index. The harness requires the following dealloc to free exactly that 0x28-byte box.
- `0x1d76fd0` records the cursor and requires arguments `(de, descriptor, 0x6424380)`; it returns a
  positioned error, which `fix_position` keeps.
- `0x2cf1300` and `0x2e31da0` behave as in `RE-010-node115-nonce-key-hex-target-vectors` and return
  unpositioned boxes.
- The allocator calls of `grow_one` and `reserve` return a fresh block of the requested capacity and
  copy the old capacity. The capacity arithmetic in `0x141e080` and `0x5c57df0` runs from the ELF.

## Evidence

`vectors.tsv` has 3,871 rows with columns input, initial cursor, initial scratch, initial capacity,
result, final cursor and final scratch (hex). The result is `ok:<20 bytes>`, `syntax:<code>@<index>`,
`type@<cursor>`, `len:<n>@<index>` or `byte:<value>:<offset>@<index>`, where index is what the error
path passed to the line/column helper. Cases: every lead byte (512), every byte after a backslash
(256), ten escapes at offsets 0..17 (180), every raw byte at field offsets 0, 7, 8, 15 and 39 (1,280),
bytes 0x00..0x22 and 0x5c ending 41..47-byte fields (252), every byte at the first and last u-escape
digit (512), 35 surrogate, short-escape and code-point cases, every prefix of an escaped and a raw field
(108), 36 whitespace and scratch variants and 700 seeded mixtures (seed 3914). Results: `ok` 235,
`syntax` 1,822 (code 12: 866, 16: 734, 4: 122, 20: 84, 5: 12, 23: 4), `type` 514, `len` 184, `byte` 1,116.

Target observations:

- The reader skips TAB, LF, CR and SPACE only (mask `0x100002600` at `0x1e3e1a8`). Form feed, VT and NBSP
  go to `peek_invalid_type` with the cursor on that byte. Exhaustion gives code 5 at the input length.
- Only `"` opens the field. A stale scratch prefix survives every non-quote exit (272 rows) and is
  cleared on the quote path (`0x1e3e207`).
- After a closing quote, an empty scratch yields a borrowed slice (scratch stays empty, 123 `ok` rows); a
  used scratch holds the complete decoded field afterwards (112 `ok` rows).
- No UTF-8 check follows the scanner: raw `0xff` or `0xf0` reach the visitor as invalid bytes
  (`byte:ff:7@42`), and a valid surrogate pair yields four UTF-8 bytes rejected by the visitor.
- Escaped TAB/LF/CR count toward the forty bytes and are skipped by the visitor, as decoded bytes.
- Errors carry the scanner cursor: a control byte gives 16 after that byte; an invalid escape gives 12
  after the escape byte with the run before the backslash in scratch; a short u-escape or end of input
  gives 4 at the end; an initial low surrogate (`DC00`) gives 20 after its digits; a high surrogate
  followed by a non-backslash or by a backslash and a non-`u` gives 23 after those bytes.
- Conversion errors are positioned by `fix_position` at the cursor after the closing quote
  (`len:42@44` for a `0X` prefix, which is not stripped).

## Implementation and comparison

`src/node115-nonce-key-decode/tests/quoted_target_vectors.rs` (MIT, independent; feature `quoted`) reads
the packet's `vectors.tsv`, or the directory in `NONCE_QUOTED_TARGET_VECTORS`. For all 3,871 rows,
`read_key` gives the target's result, final cursor and final scratch bytes, and every target error index
equals the model's final cursor (the input length for exhaustion). No crate source changed. A reference
reader in the test built from `node115_json_string_scanner::scan` equals `read_key` on every row. Three
alternative readers are refuted by target rows: a UTF-8 check after scanning (673 rows), form feed as
whitespace (6) and keeping stale scratch (583).

Controls (in `verification.json`):

- Eleven one-byte target patches, each changing rows: TAB removed from the reader mask (238), opening
  quote `0x22`->`0x27` (3,345), scratch capacity cleared instead of length (643), scanner backslash
  `0x5c`->`0x2f` (1,560), scalar-tail control bound `0x20`->`0x10` (96), escape `n` writing 0x0b (71),
  four-digit EOF bound 3->4 (3), strict low-surrogate test `0xdc00`->`0xd800` (145), second surrogate
  letter `u`->`U` (73), borrowed/scratch result branch inverted (1,530) and the word-scan quote pattern
  for byte lane 0 (6).
- Four corrupted-vector runs make the Rust test fail with exit 101: one key nibble, one cursor after a
  scanner error, one scratch byte and one invalid-type position.

## Results and limitations

- 3,871 target-run cases, 0 mismatches against `read_key`. Selected inputs, not a proof or byte identity.
- Hook contracts above are assumptions: line/column values, error box contents other than code and
  index, the invalid-type path after its entry, allocator failure and panics are not reproduced.
- Only the kind-0, width-20 descriptor of the tuple caller is run.
- No component gate is requested. All four `l1-shared` gates stay false.

Next question: run the tuple reader `0x1ddf3b0` with `0x1dbe700`, `0x1e3e180`, `0x2923da0` and
`0x1d77cf0` against `node115_nonce_key_decode::tuple::read_tuple`, with the same hooks.
