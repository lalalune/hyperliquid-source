# RE-010 #3919 · What does the #115 resting-margin update do with a stored word past i64::MAX?

- Component ID: exchange (`src/exchange/src/perp_rest_risk.rs`), follow-up to
  [perp-rest-risk](../RE-010-node115-exchange-perp-rest-risk/), which left
  "malformed rows" outside its result. Its fixtures kept every stored word
  at or below `i64::MAX`.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `b68a8502ee` (main, 2026-12-23).
- Claim status: observation for the #115 bytes and the interpreted vectors;
  inference for what the panic means in a running node (see limits).
- Scope included: the margin update `[0x4483bb0, 0x448446f)` reached from the
  rest entry `0x44875a0` and the release entry `0x4487db0`, interpreted
  offline on one stored row whose words go up to `u64::MAX`. Excluded: the
  fill callers of `0x4483bb0`, how such a row could come to be stored, the
  panic handler, zero leverage (its own packet). The binary was parsed and
  interpreted, never executed.

## Reproduce

```sh
python3 -B research/work-items/RE-010-i3919-rest-risk-malformed-rows-115/verify.py \
  | diff -u research/work-items/RE-010-i3919-rest-risk-malformed-rows-115/offline.log -
```

Python 3, `tools/x86_115.py`, Rust 1.95.0 with the vendored offline
dependencies. `--target-only` skips the Rust replay. `--save` rewrites
`vectors.tsv` and `records.json`. Build output goes to `work/`.

## Evidence

A margin row holds, per side, a value and a quantity as 64-bit words.
`0x4483bb0` reads three words as signed and tests the sign of each. Earlier
packets (for example [loc-edge-44841ba](../RE-001-node115-loc-edge-44841ba/))
mapped the two Location references; none replayed the condition.

| Address | Word | On a set top bit |
|---|---|---|
| `0x4483bc1..0x4483bc8` | the lots of the call (`[rsi+8]`) | `js 0x44841ac` |
| `0x4483fb0..0x4483fb6` | stored value of the order's side | `js 0x448440f` |
| `0x4483fcb..0x4483fd3` | stored quantity of the order's side | `js 0x44841ac` |
| `0x448419e..0x44841a6` | the same quantity, on the arm after a value overflow | falls into `0x44841ac` |

Both targets load the 43-byte message at `0x7d3212`, ``called
`Result::unwrap()` on an `Err` value``, and a panic Location, then call the
slot at `0x64df6a0` (relocated to `0x1680c30`):

| Call | Location | Decoded | Converts |
|---|---|---|---|
| `0x448442e` | `0x648ba38` | `l1/src/qtys/mod.rs:847:1` | the stored value |
| `0x44841cb` | `0x648b9f0` | `l1/src/qtys/mod.rs:848:1` | the stored quantity, and the lots |

So the source converts each of the three to a signed integer and unwraps
the result. Nothing else guards them.

Order of events, read from the vectors:

1. The lots are converted first, before the index is read. Past `i64::MAX`
   the call panics with no user or row created.
2. A limit failure (rest entry only) returns before the update is called.
3. The stored margin is computed. An overflowing price product returns here,
   with success, before either stored word is converted.
4. The stored value is converted, then added. A sum past `i64::MAX` is
   reported and saturated, as the parent packet found.
5. The stored quantity is converted. A value overflow from step 4 has
   already been reported when this one panics.

The words of the other side, the stored mark and the user's aggregate are
never tested: #115 replies with any of them at `u64::MAX`.

`verify.py` predicts, from the inputs alone, whether a call panics and at
which of the two calls, and requires the interpreter to agree: 1,148 of
1,148.

**A fourth diagnostic.** The parent packet saw three log calls (value,
quantity, aggregate). When the position is `i64::MIN` and the mark is zero,
twice the absolute position does not fit; #115 then logs with Location
`0x648bb70` and uses `u64::MAX` for the doubled position. Two arms pass that
Location and both execute here: `0x448436f` for the stored row (stored
position `i64::MIN`, stored mark 0; 17 vectors) and `0x44843bf` for the row
after the change (position `i64::MIN`, oracle 0 on a reduce-only order,
which passes the limit without the oracle; 8 vectors).

## Implementation and comparison

`update_rest` in `src/exchange/src/perp_rest_risk.rs` now refuses
(`OrderError::InvalidLayout`) when the stored value or the stored quantity of
the order's side is past `i64::MAX`, each at the point where #115 converts
it: the value before its sum, the quantity after the value sum and its
report. Before the change it saturated or subtracted and replied. The lots
were already refused by both callers. Nothing else changes; for words at or
below `i64::MAX` the code path is the same as before.

`src/exchange/tests/perp_rest_malformed_rows_115.rs` replays every vector
through `reserve_perp_rest` or `release_perp_rest` and compares the reply or
refusal, the user count, the aggregate, the seven row words and the
diagnostics.

| Vectors | Count | #115 panics | #115 replies |
|---|---|---|---|
| 31 shapes x 4 perpetuals x 2 sides | 248 | 104 | 144 |
| random, rest entry | 597 | 476 | 121 |
| random, release entry | 303 | 246 | 57 |
| all | 1,148 | 826 | 322 |

Panics by entry and word: rest value 354, rest quantity 194, release value
192, release quantity 86.

On unchanged source the main test fails at the first `value-past-max`
vector ([before.log](before.log)); with the change all four tests pass
([offline.log](offline.log)).

The fourth diagnostic is **not** reproduced. The reconstruction saturates
the doubled position to the same number, so every row word and aggregate
agrees, but it has no report for it: `RestOverflow` has three variants, and
two packet comparators match on it exhaustively. The test removes that one
Location from the #115 diagnostics before comparing and pins the count (25
vectors, 25 diagnostics) in a test of its own.

Controls on the #115 code: 8 one-byte changes (the three sign branches, the
branch on the overflow arm, the two loads that pick which word is tested,
the two branches to the fourth diagnostic) each change the observation of a
named vector.

The [order-batch emulation](../RE-008-i3919-order-batch-emulation-115/)
manifest pins `perp_rest_risk.rs`; its one digest line is updated, and its
test (5 passed) is part of the suite below.

Regression on the changed source:

| Check | Result |
|---|---|
| whole `exchange` crate test suite | 69 test binaries pass, including the zero-leverage packet's test, which maps the same error to its divide fault |
| parent packet's 2,996 rest fixtures, through its comparator as repaired in PR #17455 | 0 mismatches |
| `release-ledger/check.sh` | 0 mismatches in its four comparisons (52 each); its log differs from the stored one only in the source digests it prints, which were already stale on main |
| `RE-010-node115-exchange-perp-release/verify.py` | not run: its `compare.rs` does not compile on main (`release_perp_rest` takes 6 arguments, it passes 3) |
| `cancel-release/check.sh` | not run: its `cycle.rs` does not compile on main (E0063, missing fields) |

The release arm of `update_rest` was restructured, so its evidence is the
359 release vectors here, the crate tests and the release-ledger run.

## Results and limitations

| Measure | Result |
|---|---|
| Calls interpreted in #115 | 1,148 (789 rest, 359 release) |
| Panics, predicted from the inputs alone | 826 of 826; no panic predicted where #115 replied |
| Rust agrees after the change | 1,148 of 1,148, less the fourth diagnostic |
| Vectors with the fourth diagnostic, not reproduced | 25 |
| Instruction mutations detected | 8 of 8 |

- A panic is mapped to a refusal. What a running node does after the
  `unwrap` panic (abort, or unwind into a handler) is not examined. A
  landing pad exists at `0x448444c` (frees a buffer, resumes unwinding); the
  exception table was not read, so whether it covers the two unwrap calls
  is not established.
- Whether a stored word past `i64::MAX` can exist is not shown. The update
  itself never writes one: its sums saturate at `i64::MAX`. A row loaded
  from a snapshot is the candidate; that path is not examined.
- The rest caller refuses lots past `i64::MAX` before the limit check, and
  #115 only after it. Inference from the call order, not replayed: a limit
  failure with such lots would be a reason-3 or reason-4 reply in #115 and
  a refusal here. Not changed.
- One stored row per user, as in the parent packet. Release vectors use a
  found position, so the leverage comes from the position and not from the
  margin table.
- The release entry is driven on the state the parent harness lays for the
  rest entry; its reply word does not exist and is printed as 0.
- The fill callers of `0x4483bb0` are not replayed.
- No progress gate is requested.

Next question: does the snapshot reader of this index accept a word past
`i64::MAX`, or does it refuse the row first?
