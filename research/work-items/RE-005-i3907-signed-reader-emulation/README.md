# RE-005 #3907: the two #115 signed 64-bit varint readers on truncated, noncanonical and rejected input, in both byte orders

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no new byte windows: all four
  bodies below already have registered `serialization` windows. This packet adds behaviour vectors only.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses with half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `7949edc1ad`.
- Claim status: the rows are observations, produced by interpreting the target instructions in
  `tools/x86_115.py`. "i64" is inferred from the ZigZag step `(u >> 1) ^ -(u & 1)` on all 64 bits and the
  `IntegerType` codes the bodies report, not from symbols.
- Scope: the issue's behaviour criteria "every variant and scalar boundary, noncanonical encodings,
  truncation at each field ... asserting exact bytes plus cursor ... and output on failure", for the signed
  codecs. [RE-005-node115-signed-scalar](../RE-005-node115-signed-scalar/README.md) described these bodies
  statically; no rows compared them with `bincode-fork` until now.

| Body | FDE extent | Role |
| --- | --- | --- |
| `i64_a` | `0x2935ae0..0x2935c45` (357 B) | signed reader, callers `0x26e2c72`, `0x2706cf2` |
| `i64_b` | `0x5659e00..0x5659f65` (357 B) | second copy, caller `0x4ece8c2` |
| slow reader | `0x58225c0..0x58226fc` | via GOT `0x64e6c38` from both readers |
| invalid-integer helper | `0x5822700..0x582270e` | via GOT `0x64e6c40` (readers) and `0x64e7f78` (slow reader) |

Calling convention used by the rig (observed in the bodies): result in `rdi`, a slice reader `{ptr, len}` in
`rsi`, the endian byte in `dl`. `verify.py` checks the three GOT bindings against `.rela.dyn` and the four FDE
extents before running.

## Rows

`vectors.tsv`: 2,114 rows (1,057 per copy), columns `kind endian input status output consumed`. Inputs are
canonical ZigZag encodings of 19 values at every width boundary (0, -1, 1, 124, -125, 125, -126, +-2^15
edges, +-2^31 edges, i64::MAX, i64::MIN, +-0x123456789a), noncanonical 2/4/8-byte encodings of small
values, mixed payloads, marker 254 with 16 payload bytes and marker 255. Each is cut at every byte and padded
with 0..9 extra bytes so both sides of the fast-path threshold run, under endian bytes 0, 1 and 0x80.

Observed results (both copies identical row for row; `verify.py` refuses otherwise):

| Outcome per copy | Rows |
| --- | ---: |
| Ok | 750 |
| UnexpectedEnd | 175 |
| InvalidIntegerType | 132 |

- More than 8 bytes available: inline decode. Marker 254 gives `InvalidIntegerType(expected I32=8, found
  I128=10)`, marker 255 `(I32=8, Reserved=12)`; the marker is not consumed. The fast constructor passes
  `U32` (2) / `U128` (4) or `Reserved` (12) and the signed remap adds 6 to codes below 6.
- At most 8 bytes: the slow reader consumes the marker first. A short payload reports
  `UnexpectedEnd(width - available)` with only the marker consumed; markers 254/255 give `(I64=9, I128=10)` /
  `(I64=9, Reserved=12)` with the marker consumed; empty input gives `UnexpectedEnd(1)`.
- Endian bytes 1 and 0x80 give the same rows: only zero selects little-endian.
- Noncanonical widths are accepted (e.g. `fb0300` -> -2, `fd05..` -> -3).

## Rust comparison

`src/bincode-fork/tests/signed_reader_emulation_115.rs` decodes each row with `i64::decode` on a
`DecoderImpl<SliceReader>` (`standard()` little- or big-endian) and asserts the result and remaining slice.
All 2,114 rows match with no change to `bincode-fork`. The readers charge no budget (their callers add 8
before calling), so `bytes_read` is not compared here.

## Controls

- Target mutants: 14 one-byte edits (7 per copy), each changes rows: fast-path threshold 8 -> 9 (6 rows),
  two-byte payload `cmove` -> `cmovne` (48), ZigZag mask 1 -> 3 (350), fast rejection expected U32 -> U64 (54),
  marker-255 found Reserved -> U128 (30), slow remap +6 -> +7 (132), Ok tag 0x12 -> 0x11 (750).
- Rust mutants (`rust_mutants.py`): signed fast path needing ten bytes, fast rejection reporting I64,
  short payload leaving the marker unread, ZigZag mask 1 -> 3. All four fail the test.
- Coverage: all 99 instructions of each reader and all 5 of `0x5822700` run. In `0x58225c0`, 85 of 95 run;
  the 10 not reached (`0x582265b..0x582267c`) are the marker-253 success arm, which needs 9 available bytes,
  and both readers call the slow reader only with at most 8, so it is unreachable from these callers. The
  unsigned u64 leaves in [RE-005-i3907-leaf-decoder-emulation](../RE-005-i3907-leaf-decoder-emulation/README.md)
  leave the same 10 instructions unreached for the same reason.

## Reproduce

```sh
python3 -B research/work-items/RE-005-i3907-signed-reader-emulation/verify.py          # rows, coverage and target mutants must match
python3 -B research/work-items/RE-005-i3907-signed-reader-emulation/rust_mutants.py    # four wrong Rust models must fail
(cd src/bincode-fork && cargo test --offline --test signed_reader_emulation_115)
```

`offline.log` holds the outputs and tool versions.

## Unknowns and limits

- The callers' budget policy (the 8-unit charge before the call) is not run here.
- Signed i16/i32/i128 and fixed-int readers are not covered: this packet does not establish whether #115
  contains them.
- Domain field names of the three callers are not established.
