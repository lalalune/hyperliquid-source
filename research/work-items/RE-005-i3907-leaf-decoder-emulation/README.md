# RE-005 #3907: the 12 #115 decoder leaves on truncated, noncanonical and over-budget slices

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes. No byte windows are registered;
  the 12 bodies are the decoder seeds (`DEC` in `closure.py`) of
  [RE-005-node115-serialization-codec-closure](../RE-005-node115-serialization-codec-closure/README.md) and
  already have compared identity windows. This packet adds behaviour vectors only.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses with half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `983da967c9`.
- Claim status: the rows are observations, produced by interpreting the target instructions. The type names
  are inferred from the budget charge, the payload widths and the `IntegerType` each body reports, not from
  symbols.
- Scope: the issue's behaviour criteria "every variant and scalar boundary, noncanonical encodings,
  truncation at each field, depth/length/budget overflow ... asserting exact bytes plus cursor, budget and
  output on failure", applied to the leaves every decoder in the closure reaches. The earlier
  [behaviour-emulation packet](../RE-005-node115-serialization-behavior-emulation/README.md) ran 10 rows each
  for three of these bodies; this one runs all 12, both code units, on a full boundary grid.

| Leaf | Body (FDE extent) | Budget charge | Slow path (GOT) |
| --- | --- | ---: | --- |
| u8 | `0x232b1b0..0x232b209`, `0x2cd7960..0x2cd79b9` | 1 | - |
| u32 varint | `0x5821150..0x5821243`, `0x2cd79c0..0x2cd7ab3` | 4 | `0x64e7f70` -> `0x5822490` |
| u64 varint | `0x5821250..0x5821335`, `0x2cd7ac0..0x2cd7ba5` | 8 | `0x64e6c38` -> `0x58225c0` |
| usize varint | `0x5821340..0x5821425`, `0x2cd7bb0..0x2cd7c95` | 8 | `0x64e7f80` -> `0x5822710` |
| [u8; 20] | `0x2cd7d20..0x2cd7d86` | 20 | - |
| [u8; 32] | `0x5821430..0x58214a3`, `0x2cd7ca0..0x2cd7d13` | 32 | - |
| [u8; 2048] | `0x58214b0..0x582153d` (memcpy, GLOB_DAT `0x64df508`) | 2048 | - |

The invalid-integer helper `0x5822700` (GOT `0x64e7f78`, `0x64e6c40`, `0x64e7f88`) and the three slow readers
run as target code. `verify.py` checks every GOT binding against `.rela.dyn` and all 16 FDE extents first.

## Reproduce

```sh
python3 -B research/work-items/RE-005-i3907-leaf-decoder-emulation/verify.py          # rows, coverage and target mutants must match
python3 -B research/work-items/RE-005-i3907-leaf-decoder-emulation/rust_mutants.py    # four wrong Rust models must fail
(cd src/bincode-fork && cargo test --offline --test leaf_decoder_emulation_115)
```

Needs Python 3 with capstone (checked with 3.12.3 and capstone 5.0.7) and rustc 1.95.0. [offline.log](offline.log)
holds the output.

## Evidence

The decoder argument is `DecoderImpl<SliceReader>`: limit tag (u32) at `+0`, limit at `+8`, slice pointer
`+0x10`, slice length `+0x18`, `bytes_read` `+0x20`. Every row records the result, the bytes consumed from
the slice (pointer and length must agree) and the stored `bytes_read`.

Inputs:

- Varint leaves: 16 encodings (canonical values at every width, the noncanonical `fb 05 00`, `fc 05 00 00 00`
  and `fd 05 ..`, the markers `fd` for u32, `fe` and `ff`), each cut at every byte and padded with 0..9
  bytes, so each runs on both the fast path and the slow path. Then `fb 34 12` with 9 trailing bytes and
  the truncated `fb 34`, under nine (limit, start) pairs: the charge minus one, the charge, plus one, a mid
  budget at both sides, `u64::MAX` at both sides of the add, and zero. 266 rows per body.
- u8: four inputs without limit, then `42` and an empty slice under eight (limit, start) pairs. 20 rows per body.
- Byte arrays: lengths 0, 1, N-1, N, N+1 without limit, then N and N-1 bytes under seven pairs. 19 rows per body.

1,712 rows in [vectors.tsv](vectors.tsv); outcomes, coverage and mutants in [verification.json](verification.json).

### Observed behaviour

1. **Budget.** With a limit, each leaf charges its fixed width before reading: 1, 4, 8, 8 or N, whatever the
   encoded width. The sum is stored before it is compared, so after `LimitExceeded` the over-limit value stays
   in `bytes_read`; with limit 3, u32 leaves `bytes_read` 4. If the add overflows, `bytes_read` is unchanged.
   A successful charge stays when the read then fails: an empty slice under limit 1 gives `UnexpectedEnd(1)`
   and `bytes_read` 1. Without a limit the budget is never touched.
2. **Fast and slow paths.** u32 decodes inline when more than 4 bytes remain; u64 and usize when more than 8
   remain. Otherwise they call the slow reader. On the fast path an invalid marker consumes nothing. On the
   slow path the marker is consumed (cursor 1) before the error, and a short payload gives
   `UnexpectedEnd(width - available)` with the marker consumed.
3. **Error types.** u32 rejects `fd`/`fe`/`ff` as `InvalidIntegerType { expected: U32, found: U64 / U128 /
   Reserved }`. u64 reports `expected: U64` from the slow path but `expected: U32` from the fast path: both
   fast-path error arms load `esi = 2` before calling the helper (calls at `0x5821312` and `0x582132a`;
   `0x2cd7b82` and `0x2cd7b9a`). usize reports `expected: Usize` (5) on both paths.
4. **Noncanonical encodings are accepted.** `fb 05 00` decodes to 5 and consumes 3 bytes; `fc 05 00 00 00` and
   `fd 05 00..` likewise.
5. **Byte arrays** check the whole width once: a short slice gives `UnexpectedEnd(N - available)` with nothing
   consumed. The two layouts differ: `[u8; 20]` returns the 0x12 Ok tag with the error inline, `[u8; 32]` and
   `[u8; 2048]` return a 0/1 tag with the error at `+8`.
6. The two code units give identical rows for every leaf they share.

All 12 bodies are interpreted instruction for instruction. `0x5822700` is fully covered. The slow readers miss
only their widest complete-payload arm: `0x5822490` 9 of 88 (`0x5822544..0x5822562`, the 4-byte payload),
`0x58225c0` and `0x5822710` 10 of 95 each (`0x582265b..0x582267a`, `0x58227ab..0x58227ca`, the 8-byte payload).
The leaves call the slow reader only when at most 4 (or 8) bytes remain, so a `fc` (or `fd`) payload can never
be complete there; these arms are unreachable from the leaves.

### Target mutation controls

Eleven one-byte edits each change rows: the u8 limit compare (`0x232b1d1`, `jae`->`ja`, 4 rows), the u8
LimitExceeded tag (`0x2cd79b7`, 6), the u32 jump-table bound (`0x58211a2`, 22), the u32 fast-path threshold
(`0x2cd79f0`, 5), the u64 budget-overflow check (`0x2cd7acd`, 2), the u64 jump-table bound (`0x58212a3`, 18),
the usize expected type (`0x2cd7c69`, 18), the [u8; 20] short-input threshold (`0x2cd7d4e`, 4), the [u8; 32]
budget-overflow check (`0x2cd7caf`, 2), the [u8; 32] short-input threshold (`0x5821463`, 4) and the
[u8; 2048] limit compare (`0x58214d7`, `jbe`->`jb`, 4).

## Implementation and comparison

[`src/bincode-fork/tests/leaf_decoder_emulation_115.rs`](../../../src/bincode-fork/tests/leaf_decoder_emulation_115.rs)
replays every row through `DecoderImpl::with_initial_bytes_read(SliceReader::new(input), config, start)`, where
`config` is `standard()` or `standard().with_limit_bytes(limit)`. It decodes `u8`, `u32`, `u64`, `usize`,
`[u8; 20]`, `[u8; 32]` or `[u8; 2048]` and compares the value or the exact `DecodeError`, the remaining slice
length and `bytes_read`. All 1,712 rows agree. No crate source changed; `src/bincode-fork/src/de.rs` already
modelled the stored-before-compare budget and the fast-path `expected` type.

`rust_mutants.py` applies four wrong models to `src/bincode-fork/src/de.rs` and restores the file afterwards:

| Wrong model | Result |
| --- | --- |
| budget stored only when within the limit | fails |
| u64/usize fast path reports the slow path's expected type | fails |
| u32 fast path needs six bytes | fails |
| byte array read one byte at a time | fails |

## Results and limitations

- 1,712 rows; Rust agrees with all 1,712 on result, cursor and budget. Target mutants: 11 of 11 detected.
  Rust mutants: 4 of 4 detected. All 12 leaves are covered instruction for instruction.
- Every leaf passes byte order 0 to its slow reader (`xorl %edx, %edx`), so only little-endian rows exist here.
  The earlier behaviour-emulation packet ran the slow readers directly in both orders.
- Not covered: signed and 128-bit decoders (no such seed is in the closure), and the container and record
  decoders above these leaves, apart from the three run in
  [RE-005-i3907-container-decode-emulation](../RE-005-i3907-container-decode-emulation/README.md).
- Next question: run a closure record decoder that combines these leaves (for example the 20-byte address
  plus u64 records), and check error precedence and the budget across field boundaries.
