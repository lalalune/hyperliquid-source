# RE-005 #3907: the text of DecodeError in #115, for every variant and format option

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no new byte windows.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses with
  half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `b2feeec38f`.
- Claim status: the rows are observations, produced by interpreting target instructions with `tools/x86_115.py`.
- Scope: `Display` `0x1609a70`, `Debug` `0x16087a0`, the 16 field formatters below them and the drop of the inner I/O
  error `0x1609960`. Fifteen of these had not run in any emulation packet that the census can see.

Earlier packets replay single variants with their own evaluators and stop at `core::fmt`. Here `core::fmt` itself is
target code: the template interpreter, structure and tuple output, indenting, padding, numbers, strings and durations.
Only the writer is a double. It keeps the text and can fail at the n-th call.

## Rows

`vectors.tsv` has 5,485 rows over all 18 variants: `Display` with three and `Debug` with 15 sets of options (plain,
`#`, hexadecimal, sign, width, fill, zero padding, precision), numbers at the digit boundaries, texts with quotes, control
characters and combining marks, all 42 kinds of I/O error, and a failing writer at every call.

Findings:

- `Display` ignores the caller's options and prints the plain `Debug` text. `Debug` hands them to the fields.
- `UnexpectedVariant` prints type name, allowed values, then the found number, although `found` lies first in memory.
- A failed write stops the output; the text before it stays.
- The I/O error drop frees only the boxed form: destructor, then the value, then the 24-byte box.

## Rust comparison

`src/bincode-fork/tests/decode_error_text_115.rs` prints the same values with `bincode_fork::DecodeError`. The text, the
number of writer calls and the text left by a failed call agree on all 5,366 compared rows. 108 rows are not
compared: the test names 37 of the 42 kinds of I/O error, and a static message other than std's own cannot be built. For
the 11 drop rows only the drop of the boxed error is compared. No Rust source had to change.

## Controls

- Each of the 136 conditional branches that ran in the 19 functions of `SCOPE` was inverted. All change a row.
- `rust_mutants.py`: 7 wrong versions of `error.rs` fail the test.

## Reproduce

```sh
P=research/work-items/RE-005-i3907-decode-error-text-emulation
python3 -B $P/verify.py
python3 -B $P/rust_mutants.py
(cd src/bincode-fork && cargo test --offline --locked --test decode_error_text_115)
```

`offline.log` holds the outputs and tool versions.

## Unknowns and limits

- 1,854 of the 1,874 instructions ran. The other 20 are the cleanup when the destructor of a boxed error unwinds, and
  one no-op.
- Not covered: the I/O error forms with an operating system code or a boxed error as text, and `EncodeError`.
- The interpreter lacks three instructions that are needed here (`pcmpgtb`, `paddq`, `movzx` from a high byte). The
  packet adds them and leaves the shared tool unchanged.
