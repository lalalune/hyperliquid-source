# RE-010 #3914: target-run vectors for the nonce-record 20-byte hex field (`decode_key`)

- Component ID: `l1-shared` (issue #3914). This validates `RE-004-node115-nonce-key-decode`.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: base `af203e358`. No reference source is used.
- Claim status: the vectors and controls are observations of the target bytes. That
  `node115_nonce_key_decode::decode_key` agrees on them is a measured result over the selected inputs.
- Scope included: the fixed-width visitor `0x26fa2a0..0x26fa3a8` in kind-0 mode (`{0, out, 20}`) and
  the hex decoder `0x2eabce0..0x2eabed0`, reached through slot `0x64e0bd0` (RELATIVE -> `0x2eabce0`).
- Scope excluded: the JSON string reader `0x1e3e180`/`0x5c56b60` (the input here is an already decoded
  string), the range-width branch for a nonzero kind, and the native error objects. Two error
  constructors are recorded at their call: `0x2cf1300` (length) and `0x2e31da0` (invalid byte).

## Question

`RE-004-node115-nonce-key-decode` derives `decode_key` from instruction operands and states that no
captured code was executed or emulated. Does the Rust function reproduce the original bytes, including
its whitespace, nibble-pairing, prefix and error-index rules?

## Reproduce

From the repository root, offline. The ELF is read, never executed. The interpreter is the shared
`tools/x86_115.py`, standard library only. Rust 1.95.0 from `rust-toolchain.toml`.

```sh
python3 research/work-items/RE-010-node115-nonce-key-hex-target-vectors/verify.py --rust
CARGO_TARGET_DIR=work/target/nonce-key-decode cargo test --offline --locked --all-features --manifest-path src/node115-nonce-key-decode/Cargo.toml
cd src/node115-nonce-key-decode && cargo clippy --offline --locked --all-targets -- -D warnings
```

`verify.py` checks the digest, both FDE extents and the slot relocation. It runs `0x26fa2a0` for every
input with `0x2eabce0` executed from its bytes. The two error constructors are hooks that record their
arguments, and the panic slots `0x64df870`, `0x64df520` and `0x64df620` raise. It writes or compares
`vectors.tsv` and `verification.json`. `--rust` also runs the Rust test and three corrupted-vector
controls. A run takes about 15 s plus the Rust build.

## Evidence

`vectors.tsv` holds 3,057 rows (seed 3914). The input is given as `hex:<bytes>` or as `tpl:<prefix>:<pos>:<byte>`,
which places one byte in the 40-byte template `0123456789abcdefABCDEF0123456789abcdef01`. The
result is one of:

- `ok:<20 output bytes>:<written count>`: return pair `(0, count)`;
- `len:<n>`: `0x2cf1300(n, desc, 0x64366f0)`;
- `byte:<value>:<index>`: `0x2e31da0` receives `{tag 1, byte, index}`.

The inputs are all 256 byte values at positions 0, 1, 38 and 39, with and without `0x` (2,048 rows),
plus lengths 0..45 with and without `0x`, prefix variants, whitespace-only and odd-digit fields (109
rows). There are also 900 seeded mixtures of digits, TAB/LF/CR/SPACE and near-miss bytes such as VT,
FF, `:`, `@`, `G`, `` ` ``, `g`, DEL, 0x80 and 0xff. The results are `ok` 440, `len` 188 and `byte` 2,429.

Target observations:

- The lowercase `0x` is stripped before the width check, and the length error carries the post-strip
  length (`"0x"` -> `len:0`). `0X` is not a prefix (`"0X"+40 digits` -> `len:42`).
- TAB, LF, CR and SPACE count toward the forty bytes and are skipped. A pair forms across them:
  `"1 2"+37×'3'` gives `12 33…33 00`, count 19. A lone final nibble is dropped and the rest stays zero:
  `"123"+37 spaces` gives `12 00…`, count 1; 39 TABs + `f` give twenty zero bytes, count 0. VT (0x0b)
  and FF (0x0c) are invalid.
- An invalid-byte index counts from the start of the decoded string, prefix included. For example,
  `"0x0x…"` gives `byte:78:3`.
- The decoder returns the written count (`rdx`). `decode_key` does not model it, because the caller
  reloads the twenty bytes, per RE-004.

## Implementation and comparison

`src/node115-nonce-key-decode/tests/target_vectors.rs` (MIT, independent) reads the packet's
`vectors.tsv`, or the directory in `NONCE_KEY_TARGET_VECTORS`. All 3,057 rows agree with
`decode_key`: output bytes, `Length { payload_bytes }` and `InvalidByte { index, byte }`. An explicit
reference rule in the test equals `decode_key` on every row. Four altered rules are each refuted by target rows:
flushing the final nibble (138 rows), whitespace discarding a pending nibble (230), also stripping
`0X` (3) and rejecting whitespace (767). No crate source changed. The crate tests (30 unit tests plus
this one, `--all-features`), clippy `-D warnings` and rustfmt of the new file pass.

Controls (in `verification.json`):

- Seven one-byte target patches. Six change the vectors: prefix `0x7830`->`0x5830` changes 1,535 rows,
  no pointer advance 1,436, space removed from the mask 571, `A..F` offset 433, `a..f` offset 432 and
  index adjustment `2*prefix`->`prefix` 1,218.
- One patch is equivalent: phase `len & 1`->`len & 0` at `0x2eabcf8` changes no row. The kind-0 caller
  reaches `0x2eabce0` only with exactly forty bytes, so the odd-length phase is unreachable from this
  caller. `verify.py` requires this outcome too.
- Three corrupted-vector runs make the Rust test fail with exit 101: one output nibble, one length and
  one invalid-byte index.

## Results and limitations

- 3,057 target-run cases, 0 mismatches. These are selected inputs, not a proof or byte identity.
- The JSON escape and UTF-8 reading before this visitor is excluded, as are the native error text
  and objects and the range-width branch.
- No component gate is requested. All four `l1-shared` gates stay false.

Next question: run the quoted-field reader `0x1e3e180` with `0x5c56b60` against
`node115_nonce_key_decode::quoted`, and then the tuple reader `0x1ddf3b0`. Use the same hooks for
allocation and errors. This extends target-run validation from the decoded string to the JSON text.
