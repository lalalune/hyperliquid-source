# RE-010 #3919 · What does the #115 resting-margin update do with a zero leverage?

- Component ID: exchange (`src/exchange/src/perp_rest_risk.rs`), follow-up to
  [perp-rest-risk](../RE-010-node115-exchange-perp-rest-risk/), which left
  "zero-leverage traps" outside its result.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `619f06ac4e` (main, 2026-12-21).
- Claim status: observation for the #115 bytes and the interpreted vectors;
  inference for the meaning of a divide fault in a running node (see limits).
- Scope included: the rest entry `0x44875a0` and the margin update
  `[0x4483bb0, 0x448446f)` it calls at `0x4487834`, interpreted offline with a
  zero leverage from each source the entry has. Excluded: the release and fill
  callers of `0x4483bb0`, how a zero leverage could be stored, and the fault
  handler. The binary was parsed and interpreted, never executed.

## Reproduce

```sh
python3 -B research/work-items/RE-010-i3919-rest-risk-zero-leverage-115/verify.py \
  | diff -u research/work-items/RE-010-i3919-rest-risk-zero-leverage-115/offline.log -
```

Python 3, `tools/x86_115.py`, Rust 1.95.0 with the vendored offline
dependencies. `--target-only` skips the Rust replay. `--save` rewrites
`vectors.tsv` and `records.json`. Build output goes to `work/`.

## Evidence

`0x4483bb0` holds eight `div` instructions. Four divide by a side quantity
(`0x4483ee4`, `0x4483ef9`, `0x4484089`, `0x448409e`). The other four divide an
exposure by the row's leverage:

| Address | Bytes | Divisor | Quotient |
|---|---|---|---|
| `0x4483f5e` | `49 f7 f0` | `r8` | margin of the stored row |
| `0x4483f73` | `41 f7 f0` | `r8d` | same, 32-bit form |
| `0x44840db` | `48 f7 74 24 10` | `[rsp+0x10]` | margin after the append |
| `0x44840e7` | `f7 74 24 10` | `[rsp+0x10]` | same, 32-bit form |

Each pair is one source division. `shr rax, 0x20; je` at `0x4483f53` and
`0x44840d0` picks the 32-bit form when the exposure fits in 32 bits. No
instruction tests the divisor: in 385 vectors a zero reaches the `div`.

Order of events inside `0x4483bb0`, read from the vectors:

1. The user and the asset row are found or created. A new row is created with
   the caller's leverage.
2. `0x4483f5e`/`0x4483f73` divide the stored row's exposure by the **stored**
   leverage. A zero here faults whatever the caller passed.
3. `0x4483f82` tests the product of limit and requested lots. On overflow the
   function returns and the caller replies bit 63 plus 27.
4. The side value and quantity are added, and price, position and leverage are
   overwritten.
5. `0x44840db`/`0x44840e7` divide the new exposure by the **caller's**
   leverage. A zero here faults with the row from step 4 already written and
   the aggregate untouched.

So a zero caller leverage does not always fault. With an existing row whose
stored leverage is nonzero, a product overflow at step 3 returns the normal
reply (8 of 8 vectors, `found-zero-product-overflow`). A limit failure
(reasons 3 and 4) returns before the row is read (24 of 24).

Sources of the zero in the vectors: the found position's leverage, the first
margin tier when the position is missing (the cap at 20 keeps a zero), the
same with no account, and the stored row.

## Implementation and comparison

`reserve_perp_rest` returned `InvalidLayout` as soon as the caller's leverage
was zero, before the index was touched. That refused the overflow return
above, and it refused before the row #115 has written by the time it faults.
The early return now applies only to release, which is not replayed here.
`margin()` already refuses a zero divisor, and it is called at the same two
points as the #115 divisions, so on the rest path the refusal happens where
#115 divides and nowhere else.

`src/exchange/tests/perp_rest_zero_leverage_115.rs` replays all 888 vectors.
A fault in #115 must be `InvalidLayout` in Rust and a reply must be the same
reply. In both cases the user count, aggregate, row presence, the seven row
words and the overflow diagnostics must be equal. `before.log` is the same
test on unchanged `main`: 2 of 3 tests fail.

Controls: every zero shape has a twin at leverage one (144 vectors, 0 faults).
Six one-byte changes to the #115 code each change a vector: the four `div`
instructions turned into `not`, and the two width selectors forced to the
32-bit form.

## Results and limitations

| Measure | Result |
|---|---|
| Vectors interpreted in #115 | 888 |
| Divide faults (`0x4483f5e`, `0x4483f73`, `0x44840db`, `0x44840e7`) | 385 (68, 231, 56, 30) |
| Replies (bit 63 plus 27, 3, 4) | 503 (263, 155, 85) |
| Rust agrees, reply or refusal and ledger row | 888 of 888 |
| Rust agrees on unchanged `main` | fails, see `before.log` |
| Instruction mutations detected | 6 of 6 |

- The interpreter stops at the `div`. That the process then dies is the usual
  result of `#DE` on Linux and is not observed here. The row state at the
  fault is recorded and matched, but nothing shows it is ever read again.
- Rust reports the fault as `InvalidLayout`, the existing value for inputs
  with no #115 reply. It does not record which of the two divisions refused.
- Whether a stored or tier leverage of zero can occur in a valid state is not
  established. No reachability claim is made.
- Only the rest entry is interpreted. The release path shares `0x4483bb0`
  and the same Rust function. It is not replayed with a zero, so its Rust
  refusal before the index is kept as it was.
- The parent packet's `compare.rs` no longer builds on `main`
  (`PerpBookOrder` gained a `builder` field). It is pinned by that packet's
  manifest and is left unchanged.
- [order-batch-emulation](../RE-008-i3919-order-batch-emulation-115/) pins
  `perp_rest_risk.rs` in its manifest. That one line is updated to the new
  digest. Its `verify.py --check` output is still identical to its
  `offline.log` with the changed source.
- No progress gate is requested.

Next question: can the first margin tier or a stored position carry a zero
leverage after `0x420adb0` and the leverage-update action, or do their
writers exclude it?
