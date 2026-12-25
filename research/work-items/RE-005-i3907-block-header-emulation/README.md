# RE-005 #3907: the two #115 block-header decoders run end to end on boundary, truncated, over-budget and refused input

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no new byte windows.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses with
  half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `04e6cead4a`.
- Claim status: the rows are observations, produced by interpreting target instructions with
  `tools/x86_115.py`. Names such as "QC", "timeout certificate" and "timestamp" are inferred, as in the earlier
  packets for these bodies.
- Scope: the issue's behaviour criteria (scalar boundaries, truncation at each field, budget overflow,
  allocation failure) for one complete message type and everything it calls. Earlier packets described these
  bodies statically or compared parts of them; none ran them from wire bytes to result.

| Decoder | FDE extent | Caller |
| --- | --- | --- |
| lower | `0x2cdc130..0x2cdc7d1` | `0x282daa0` |
| upper | `0x59d5ea0..0x59d6516` | `0x5b56660` |

Field order on the wire: 20-byte address, vector of 32-byte hashes, timestamp (i64 seconds, u32 nanoseconds),
u32 parent tag, then a QC (tag 0) or a timeout certificate and an optional QC (tag 1).

## What runs as target code

42 codec functions, 18 in the lower copy, 20 in the upper and 4 shared, are listed with interpreted instruction counts in
`verification.json`. The vote sorts, deduplication, ring and B-tree builders and the drop glue run as target code
too. Doubles: the allocator, memcpy/memmove/memcmp, the allocation-error handlers, the core panic entries, and
alloc's `format` at `0x141e3a0`. For `format` the harness checks the template bytes, the arguments and their
Display functions, then produces the text itself. Some instructions of the codec functions do not run; the
per-function counts show how many.

## Rows

`vectors.tsv` holds 2,067 inputs. Each ran through both decoders (4,134 runs) and the two agree on every column:
status, output, bytes consumed, budget and the ordered allocator calls. `^N` in the input column means the first
N bytes of the last input written in full.

| Kind | Rows | Input |
| --- | ---: | --- |
| `time` | 216 | 27 seconds values by 8 nanoseconds values, both ends of the accepted range |
| `shape`, `full` | 25 | 0, 1 and 3 hashes, both parents, optional QC absent, empty and filled |
| `qc_votes`, `tc_votes`, `extra_votes`, `fit64` | 38 | 20, 21, 64, 65, 66 and 130 votes, unique and repeated signers |
| `marker`, `tag` | 63 | integer markers 253, 254 and 255 at six fields, bad parent and option tags |
| `cut` | 408 | the 408-byte full header cut at every byte |
| `limit`, `limit_qc` | 1,272 | every budget from 0 to the first three that succeed, for both parent kinds |
| `late` | 9 | the last fields fail while rings and trees are alive |
| `refuse`, `refuse_big` | 36 | each allocation refused in turn, for the full header and for one with three B-trees |

| Outcome per decoder | Rows |
| --- | ---: |
| Ok | 163 |
| LimitExceeded | 1,266 |
| UnexpectedEnd | 425 |
| OtherString ("invalid time") | 122 |
| InvalidIntegerType | 42 |
| UnexpectedVariant | 13 |
| allocation-error handler, no return | 36 |

Findings:

- Nanoseconds of 2,000,000,000 and above are refused. Values from 1,000,000,000 are accepted only when the second
  of the day is 59 modulo 60 (chrono's leap-second form).
- The message is `invalid time secs={i64} nsecs={u32}`.
- Up to 64 distinct signers give a ring, 65 and more a B-tree, for both vote kinds. 65 votes with one repeated
  signer still give a ring, and of two equal signers the later one on the wire survives.
- When the optional QC fails, `0x2c98b20` frees the certificate rows, then the timeout rows, and the decoder frees
  the hash vector last.

## Rust comparison

- `src/bincode-fork/tests/block_header_emulation_115.rs`: `BlockHeaderWire::decode` gives the target's status,
  output, cursor and budget on all 2,031 returning rows. No change to the crate. The 36 refusal rows are skipped
  there.
- `src/node115-bincode-container-codec/tests/block_header_emulation_115.rs`: `decode_header_2cdc130` is compared on
  the same columns plus the container kind, the capacities and every allocator call, on all 2,067 rows. This crate has
  no packed date, so the `date` field alone is left out.
- Divergence found and fixed: `DecodedParent` declared `prefix` first, so Rust freed the hash vector before the
  certificates. 372 rows differed in the order of the free calls. `prefix` is now the last field.

## Controls

- 21 one-byte edits of the target (11 lower, 10 upper) each change rows.
- `rust_mutants.py`: 8 wrong Rust models fail their test, including the old field order (372 rows).

## Reproduce

```sh
python3 -B research/work-items/RE-005-i3907-block-header-emulation/verify.py          # rows, coverage and target mutants must match
python3 -B research/work-items/RE-005-i3907-block-header-emulation/rust_mutants.py    # eight wrong Rust models must fail
(cd src/bincode-fork && cargo test --offline --locked --test block_header_emulation_115)
(cd src/node115-bincode-container-codec && cargo test --offline --locked --test block_header_emulation_115)
```

`offline.log` holds the outputs and tool versions.

## Unknowns and limits

- The doubles are models: real allocator failure, unwinding after a panic and the formatter's own allocation are
  not run.
- Only the little-endian varint configuration these decoders are compiled for is covered.
- The header encoders and the callers `0x282daa0` and `0x5b56660` are not run here.
- Nothing here establishes that a peer sends these inputs or how the node acts on a decode error.
