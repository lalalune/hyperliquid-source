# RE-004: Which paths of the #115 fee quote 0x3c15ba0 did the earlier corpora miss, and what do they do?

- Component ID: `fees` (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `cc5c7fb1302c81ff9ab3fefa8d74e437bf5924b1` at packet start.
- Claim status:
  - **observation**: instruction bytes, FDE and LSDA records, panic locations, and every
    interpreted output in [residual.tsv](residual.tsv);
  - **inference**: the names of the slots (allocator, `handle_error`, `unwrap_failed`, release)
    and of the share element fields;
  - **unresolved**: listed under Results.
- Scope included: the 85 instructions of `0x3c15ba0..0x3c16675` (FDE) that neither
  `../RE-010-node115-netting-fees/quotes.py` (1,536 cases) nor `builder_quotes.py` (768 cases)
  visits. The issue lists this as "Execute the 205 instructions of `0x3c15ba0` that the quote
  packet does not reach, or show that they cannot be reached. Include the builder path."
  The builder corpus already lowered 205 to 85.
- Scope excluded: the unvisited instructions of the helpers `0x3c154d0`, `0x3c17390` and
  `0x3c15810` (B-tree form of the user volume window), the callers, and byte identity.

Coordinates are ELF virtual addresses. An FDE range is an unwind extent, not a source boundary.

## Reproduce

From the repository root, Python 3.12 with capstone 5.0.7, Rust 1.95.0:

```sh
python3 -B research/work-items/RE-004-i3913-quote-residual-paths/verify.py
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --lib quote_
(cd research/work-items/RE-004-i3913-quote-residual-paths && sha256sum -c MANIFEST.sha256)
```

`verify.py` loads the pinned image and runs its bytes in the interpreter of
`tools/risk_position_update115.py`; it never executes the binary and takes about two seconds.
It imports the two earlier generators to measure their coverage and reuses the builder
generator's authentication (5 FDE extents and raw SHA-256, 4 slots, 2 call edges, 4 constants).
`--write` regenerates `residual.tsv`; without it the file must equal the regenerated text.
[offline.log](offline.log) holds the outputs of all three commands and of the Rust mutants.

## Evidence

### Harness

The fixture layout is that of `builder_quotes.py` (tracker, user, referrer and builder rows, one
deque volume row). Four inputs are new: the option tag of the scale at input `+0x00`, a nonempty
builder share list, a forged share length, and a null allocation. Notionals may be negative.

Target code: `0x3c15ba0`, `0x3c154d0`, `0x3c17390`, `0x3c15810` and `0x4561f70`. Hooked:

- the keyed lookup `0x4716f00`, with table and key checks, as in the earlier corpora;
- slot `0x64df480` (RELATIVE `0x6355830`, size in `rdi`): bump allocator, or null when the case
  asks for an allocation failure;
- slot `0x64df508` (GLOB_DAT, memcpy): checked copy into a known block;
- slot `0x64e4ea8` (RELATIVE `0x4524e40`, overflow report): recorded as (`rdi`, `rsi`), returns;
- slots `0x64df498` (RELATIVE `0x141e264`, called with (align, size)), `0x64df6a0` (RELATIVE
  `0x1680c30`, `unwrap_failed`-shaped) and `0x64df4a0` (RELATIVE `0x635de30`, release): stop the
  case and record the arguments.

`verify.py` checks all eight call edges of these slots in the body (`0x3c15fef`, `0x3c16013`,
`0x3c16045`, `0x3c165a3`, `0x3c165df`, `0x3c1662c`, `0x3c1663a`, `0x3c16667`) and the
`_Unwind_Resume` call `0x3c16670 -> 0x63f0a50`.

### Coverage

| Corpus | `0x3c15ba0` instructions visited |
| --- | --- |
| quotes.py + builder_quotes.py (2,304 cases) | 508 / 593 |
| + this corpus (41 cases) | 579 / 593 |

71 of the 85 earlier gaps are executed. The 14 left are shown unreachable by ordinary control flow:

- `0x3c15f86` (1 instruction). It zeroes the explicit builder charge when the product at
  `0x3c15f56` is `+inf` or NaN (`ucomisd`/`je` against `+inf` at `0x459010`). `xmm0` is
  `cvtsi2sd r12` at `0x3c15df8`, after the `js` at `0x3c15de5` sent a negative `r12` to the panic.
  No instruction in `0x3c15dfd..0x3c15f56` writes `xmm0` (capstone register access). `xmm1` is a
  u64 converted exactly and divided by 100,000. The product is at most 1.70e33, so it is finite and
  never NaN.
- `0x3c16640..0x3c16675` (13 instructions): landing pads. The LSDA of the FDE has six call-site
  rows. Pad `0x3c16642` covers the builder reward call `0x3c160c5`, the lookup `0x3c162df` and
  the referral reward call `0x3c16362`. Pad `0x3c16640` (a `jmp` to `0x3c16642`) covers the report
  call `0x3c165a3`. The pad tests the share capacity at `rsp+0x58` doubled, which is zero for both
  0 and the absent niche `i64::MIN`. Otherwise it releases `capacity << 5` bytes through
  `0x64df4a0`, then calls `_Unwind_Resume`. It runs only when one of those calls unwinds, which the
  interpreter does not model.

### Interpreted observations (41 cases: 34 return, 7 diverge)

- **Absent scale option** (`0x3c15cfe..0x3c15d0b`, `0x3c16195..0x3c161a2`; 12 cases, in and outside
  a trial). With input `+0x00` = 0 the multiplier is 0.0. The scale word at `+0x08` is not read:
  the fixtures put 5.0 or 0.5 there and get the multiplier-0 result. The reduced byte at `+0x10` is
  still read and still applies the factor 0.1. For a multiplier of 0 the rebate split and the plain
  split agree (0, r), so the `ja` at `0x3c15d0b` changes nothing. This is why the first mutation
  chosen there went undetected and was replaced.
- **Nonempty builder shares** (`0x3c1600d..0x3c1604e`; 6 cases with 1 to 3 shares, both modes,
  zero fee and rebate). The share list (32-byte elements: u64 share at `+0`, address at `+8`,
  4 padding bytes) is cloned: one allocation of `32 * len` and one memcpy of the same size. The
  result has capacity = length = len, a new pointer, and the padding bytes copied too. The input
  list is unchanged. Debit, rebate, trial, distribution, referral and the builder amount equal those
  of the same case with an empty list (`verify.py` reruns each of the 8 returning cases with shares
  with an empty list and compares). The quote reads no share.
- **Clone failures** (`0x3c15fea..0x3c15fef`, `0x3c16632..0x3c1663a`; 4 cases).
  - A length of `2^58` or `2^59` fails the `shr 0x3b` / `cmp 0x7ffffffffffffff8` test. The case then
    calls `0x64df498` with (0, `len << 5` wrapped) before any allocation.
  - The largest accepted length `(2^63 - 8) / 32` passes the test and reaches the allocator. A
    null result (the hook returns one, as it does for the 2-share case) calls `0x64df498` with
    (8, size).
- **Builder stake reward clamp** (`0x3c1625f..0x3c1626b`; 3 cases). With factor `+1e300` the
  reward is clamped to `i64::MAX`. The distributable fee becomes `fee - i64::MAX`, and the builder
  amount is explicit + `i64::MAX`. With `-1e300` the clamped value is not positive, so ordinary
  referral runs.
- **Referrer reward clamp** (`0x3c1652c..0x3c16538`; 3 cases, mode 1, keep `+-1e300`). Clamped to
  `i64::MAX`, or to a present referral of amount 0.
- **Apportioned share clamp and residual overflow** (`0x3c16454..0x3c16460`,
  `0x3c1659a..0x3c165c8`; 6 cases). A negative multiplier (-0.5, -0.9, -2) gives a share fraction
  outside [0, 1]. The share `trunc(remaining * fraction)` clamps to `i64::MIN` or `i64::MAX`.
  `remaining - share` overflows in 3 cases; each calls the report once with
  `rsi = 0x64935f8` (`l1/src/qtys/impl_ntl.rs:70:1`) and saturates. One case reaches exactly
  `i64::MAX` without overflow and without a report.
- **Debit carry** (`0x3c165cd..0x3c16608`; 4 cases). With base fee and trial surcharge both clamped
  to `i64::MAX`, `add r13, r12` at `0x3c15f16` gives `2^64 - 2` and does not carry. Adding a nonzero
  explicit builder charge carries at `0x3c15fb7`. The debit saturates to `u64::MAX`, and the report
  is called once with `rsi = 0x64765d0` (`l1/src/qtys/mod.rs:833:1`). With no trial surcharge the
  debit is `2^64 - 2` and nothing is reported.
- **Negative notional** (`0x3c1660d..0x3c1662c`; 3 cases). Before any rate is read, the `js` at
  `0x3c15de5` calls `0x64df6a0` with the message "called `Result::unwrap()` on an `Err` value"
  (`0x7bc44d`, 43 bytes) and location `0x6476588` (`l1/src/qtys/mod.rs:847:1`). The signed notional
  is converted to an unsigned quantity, and that conversion fails.

### Controls

Each of 11 one-byte instruction mutations changes a recorded output:

- the scale-option test on both paths (`0x3c15cfc`, `0x3c16190`);
- the reduced-byte displacement (`0x3c15d0a`);
- the share element size (`0x3c15fc7`);
- the capacity test (`0x3c15fe4`);
- both saturations (`0x3c165c3`, `0x3c16606`);
- the sign guard (`0x3c15de6`);
- the three clamps (`0x3c1626d`, `0x3c1653a`, `0x3c16462`).

## Implementation and comparison

The existing Rust quote (`Quotes::quote_with_builder` in `src/action-dispatch/src/fees.rs`) is
unchanged. The new test `quote_residual_paths_match_the_interpreted_target` in
`src/action-dispatch/src/fees/quote_tests.rs` reads `residual.tsv` and does the following:

- It replays all 34 returning cases. Debit, rebate, trial, distribution, referral and the builder
  amount all agree. The absent option is modeled as multiplier 0.0, and nonempty share lists are
  passed as `BuilderShare` values.
- It checks that the target copied the shares exactly. The Rust builder is borrowed and unchanged.
- It checks where reports occur:
  - `0x64765d0` exactly where a builder is present and the debit saturates;
  - `0x64935f8`, in the cases without a builder, exactly where `remaining.checked_sub(share)` fails.
    `remaining` is recomputed from the outputs.
- It checks that the 7 diverging cases are the 3 negative notionals (`unwrap_failed`) and the 4
  clone failures (`handle_error`). The Rust quote takes a `u64` notional, and its callers bound it.

Four Rust mutants are each refuted by the new test:

- the absent option reads the scale word;
- `wrapping_sub` for the residual;
- `wrapping_add` for the debit;
- a builder reward clamped below `i64::MAX`.

## Results and limitations

| Measure | Value |
| --- | --- |
| Cases | 41 (34 return, 7 diverge), 22,686 interpreted steps |
| `0x3c15ba0` coverage | 579 / 593 executed; the other 14 shown unreachable without unwinding (1) or reached only by unwinding (13) |
| Prior gaps executed | 71 / 85 |
| Controls | 11 / 11 instruction mutations detected; 4 / 4 Rust mutants refuted |
| Rust replay | 34 / 34 returning cases equal; 6 / 6 reports placed |
| `residual.tsv` SHA-256 | `cd4cda7fbd002d3b3de3a46ff85f365752d62915a489485f1a517812169a82f0` |

No progress gate is requested. This is not a byte-identity claim and adds no byte window.

Unresolved:

- The Rust quote does not emit the two overflow reports, and the dispatch layer has no sink for
  them. Only their placement is checked here.
- The landing pad is decoded statically. No interpreted unwind runs through it.
- Which DEX configuration, if any, supplies a negative multiplier is not established. Only the
  arithmetic for one is.
- The share list is copied into the result. Where the callers (`0x44859a0`, `0x4487fa0`) distribute
  it is outside this packet.
- The helper gaps (23 + 21 + 24 instructions) are the B-tree form of the user volume window at
  user `+0xa0`, iterated through `0x37c6220`. They are not run here.

Next question: run `0x3c154d0`, `0x3c17390` and `0x3c15810` on a B-tree volume window (first word
`i64::MIN`, root at `+0xa8`), so that the 14-day sums of the quote are checked on both window kinds.
