# RE-004: What does the #115 spot fill writer `0x3c10000` do to the fee ledger and the volumes?

- Component ID: `fees` (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `5fa768e091` at packet start.
- Claim status:
  - **observation**: instruction bytes, FDE extents, the writer's call list (no `0x46a6860`), and
    every interpreted output in [cases.tsv](cases.tsv);
  - **inference**: the names "raw" volume (the valued notional) and "scaled" volume (after the
    mode factor), "classified" for a base token in the `A+0x210` set or keying the `A+0x58` map,
    and "quote" for side `+0x38..+0xbf`;
  - **unresolved**: listed under Results.
- Scope included: the open item of `../RE-004-i3913-perp-fill-trial-ledger` ("running `0x3c10000`
  and showing that its side holds the quote at `+0x38`"): the spot writer from entry to return,
  with the price conversion `0x434f660`, the mode reader `0x3d4e450`, its token test `0x3c07600`
  (slot `0x64e4ec8`), the distributor `0x3c1ae50` and the credit `0x3c1a250` as target code.
- Scope excluded: the spot quote `0x3c16680` itself (the records here are synthetic, in its
  layout); the data flow inside the spot fee pass `0x3c0e500` from its `0x3c11de0` calls to the
  copy (only the copy is cited); the vacant paths of the hooked maps; internal B-tree nodes and
  the vector forms of the spot-state maps; byte identity.

Coordinates are ELF virtual addresses. An FDE range is an unwind extent, not a source boundary.
`A` is the writer's first argument (the spot state; its token meta starts at `A+0x10`).

## Reproduce

From the repository root, Python 3.12 with capstone 5.0.7, Rust 1.95.0:

```sh
python3 -B research/work-items/RE-004-i3913-spot-fill-writer/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test spot_fill_writer_emulation
(cd research/work-items/RE-004-i3913-spot-fill-writer && sha256sum -c MANIFEST.sha256)
```

`verify.py` never executes the binary and takes about 3 seconds with the controls. It reuses the
window helpers of `../RE-004-node115-volume-maker-lane-115/verify.py` and the ledger fixture and
hooks of `../RE-004-i3913-referral-ledger-writers/verify.py`. `--write` regenerates `cases.tsv`,
which the Rust test reads; without it the file must equal the regenerated text.
[offline.log](offline.log) holds the outputs.

## Evidence

### 1. Static (7 FDEs, 26 byte facts, the writer's 49 calls)

- The spot fee pass copies a 0x88-byte record to fill `+0x160` = side 1 `+0x38`
  (`0x3c0ef37` `leaq 0x160(%r14),%rdi`, `0x3c0ef87` `movl $0x88,%edx`, `0x3c0ef8c` memcpy slot
  `0x64df508`); side 1 starts at fill `+0x128` in the writer (`0x3c105ff`).
- The writer reads side `+0x38` as the quote kind (`0x3c10637`, kind 2 skips the ledger at
  `0x3c1063f`), `+0x40` referral, `+0x48` referrer, `+0x60..+0x70` builder rows, `+0x78`
  builder amount, `+0x80` builder, `+0x98`/`+0xa0`/`+0xa8` debit/rebate/trial
  (`0x3c1095f`, `0x3c10966`, `0x3c10aa0`): the 0x3c15ba0 quote layout `+0x00..+0x70` shifted by 0x38.
- The record goes to `0x3c1ae50` at `0x3c10bc9`; the FDE has no call to `0x46a6860`
  (capstone call list), so spot fee words reach the ledger **unscaled** (the perp writer
  multiplies them by 100).

### 2. Interpreted (40 cases, [cases.tsv](cases.tsv))

Each case runs `0x3c10000(A, fill, side, fee state)` from entry to return.

- **Target code:** 43 functions, 3,869 distinct instructions; 835 of the writer's 1,001
  (`0x434f660` 63, `0x3d4e450` 49, `0x3c07600` 53, `0x3c1ae50` 247, `0x3c1a250` 83), the ledger
  entries and their B-tree code, the day-window code `0x3cd6230`/`0x3f18230`/`0x3cd2dd0`/
  `0x3f163b0`, and the spot-state B-tree searches (inlined) on real leaf nodes.
- **Hooked** (each checks its arguments): the fee-state user map (hash `0x4717440` with keys at
  state `+0xe8/+0xf0`, probe `0x3ee6280`, entries `0x4717c50`/`0x4718060`), the user-volume map
  at `A+0x370` (hash with `A+0x3a8/+0x3b0` on the 20-byte user, probe `0x3ee69c0` at `A+0x388`
  with the entries `A+0x378/+0x380`, entry `0x4717fb0`), occupied entries only; the allocator
  slots, memcpy/memmove/memset/memcmp, the report slot `0x64e4ea8` (logged) and the panic slots.
- **Not run** (166 writer instructions, by range in the `verify.py` output): descents into
  internal B-tree nodes, the vector form of the `A+0x298` map (`0x45547e0`) and the fallback
  `0x3c49360` (slot `0x64e7168`) for a token without an entry, the hashed lookups of the
  `A+0x58`/`A+0xe8` maps (more than one entry), the vacant-entry paths of the two hooked maps, and
  the panic and unwind blocks `0x3c1120b..0x3c1128e`. Every saturation report site runs.

Every case equals the independent model in `verify.py` in the ledger of every user (kind, rows,
six words), the second map at state `+0x138`, each user-volume value (`+0x40`, `+0x48`, the day
window at `+0x20`), the exchange window at `A+0x4d0` and the report Locations in order. The
builder rows are cloned once per record and that allocation is freed.

What the writer does, for side `s` (user `u`, counterparty `o`), ledger key = spot row `+0x08`
(the quote token):

1. **Raw volume.** Quote token 0 or in the `A+0x350` set: `n = fill+0x250 * fill+0x260`
   (0 on overflow or above `i64::MAX - 1`), then `0x434f660(n, token, A+0x298[token])` =
   `n * price / 10^(row+0x49 - row+0x48)`, or `(n / 10^d) * price` when the product overflows, whose
   overflow fails; a failed conversion or a value at or above `0x28f5c28f5c28f5c` keeps `n`.
   Otherwise a base token in the `A+0x338` set gives `A+0x298[base] * fill+0x260` (same zero
   rule); any other pair gives 0.
2. **Scaled volume.** `0x3d4e450`: base token in the `A+0x300` set divides by 5; a classified base
   token (in `A+0x210`, or keying the `A+0x58` map, `0x3c07600`) multiplies by `A+0x1c8` with a
   saturating `i64` cast (negatives and NaN give 0); otherwise unchanged. Both volumes are then
   divided by 1,000,000 (`0x431bde82d7b634db`, shift 18).
3. **Ledger.** Kind 2: nothing. Unclassified: `V(u) += scaled`. Classified: when the debit, less
   the referral for an odd kind (floored at 0), exceeds the builder amount (0 without builder),
   `V(o) += scaled` then `V(u) += scaled`; otherwise no `V` credit. Then the **unscaled** record
   goes to the distributor: `T(u) += trial`; for an odd kind (the flag is the low bit, so kind 3
   counts as referred) `F(u) += (debit - rebate) - trial` (each borrow reports `0x6487478` and
   gives 0), `r(u) += referral`, `U(referrer) += referral`; builder rows get
   `floor(numerator / 100000 * amount)` while it fits (a row above 1.01 is skipped) and the builder
   the rest, through `0x3c1a250`. `V` saturates with one report `0x6493948` per word.
4. **Volumes.** Unclassified: `u` with lane `fill+0x284 == s`. Classified, kind other than 2 and
   fee beyond the builder amount: `u` with that lane and `o` with the other lane. Otherwise none.
   For each: when the scaled volume (before the division) is at least 1e6, `+0x40 += scaled`,
   `+0x48 += raw` and the fill date's day row (fill `+0x278`) gains `scaled` in its lane; below
   1e6 only `+0x48 += raw`. The exchange window `A+0x4d0` gains `(scaled, raw)` on the fill date
   for an unclassified side 1, or for the classified case that credited both users. Each word
   saturates with a report `0x6493948`.

Controls: each of 9 one-byte mutations of the writer changes the outputs: kind 2 no longer
skipping (`0x3c1063e`), the classified test inverted (`0x3c1065e`), the fee test reading the
rebate (`0x3c10666`), record `+0x70` from the rebate (`0x3c10aa3`), counterparty and own `V`
gaining the raw volume (`0x3c1084b`, `0x3c10955`), the record flag from `r12b` (`0x3c1096f`),
the volume threshold 1e6 + 1 (`0x3c10c82`), mode 1 dividing by 10 (`0x3c102ee`).

## Implementation and comparison

- New `src/node115-fees/src/spot_fill.rs` (MIT, independently written): `raw_volume` with
  `Valuation` and `convert` (`0x434f660`), `scaled_volume` with `VolumeMode`, `SpotVolumes`
  (`VolumeEntry` per user, exchange window), the `SiteSink` report sites, `SpotFill` with
  `fee_beyond_builder` and the unscaled `record`, and `settle_spot_fill`. It reuses
  `fill_settlement::FeeUsers::distribute` and `daily_credit::day_entry`; existing APIs are
  unchanged.
- New test `src/node115-fees/tests/spot_fill_writer_emulation.rs`:
  - `settle_spot_fill_replays_the_interpreted_writer`: recomputes the raw and scaled volume from
    the fixture's spot state and compares them with each case, then reproduces all 40 cases
    (ledgers of all six users with kinds, second map, both volume values, exchange window,
    report Locations in order);
  - `spot_records_reach_the_distributor_unscaled`: `T`, `r` and `F` change by the record words
    themselves;
  - `classified_tokens_credit_both_sides_only_beyond_the_builder_amount`.
- Rust mutation controls (each applied to `spot_fill.rs`, test rerun, file restored): only the
  own `V` for a classified token, record `+0x70` from the rebate, the flag only for kind 1, the
  threshold above 1e6, the lane inverted, the exchange window on side 0, mode 1 dividing by 4,
  a non-strict fee test, a failed conversion giving 0: 9/9 fail the tests.

## Results and limitations

| Measure | Value |
| --- | --- |
| Static | 7 FDE extents, 26 byte facts, the writer's call list |
| Cases | 40, all returning |
| Target code run | 43 functions, 3,869 distinct instructions (835 / 1,001 of `0x3c10000`) |
| Model agreement | 40 / 40 (Python), 40 / 40 (Rust) |
| Controls | 9 / 9 target mutations, 9 / 9 Rust mutations |
| outputs SHA-256 | `e0ad6d98b461911b23c13583919bd63e2c6337da816726d02c86cfb00b54d000` |
| `cases.tsv` SHA-256 | `f80712246fd4b75bc0ae830bf3c7f89f0e21cd2dc49f76af5dc57e6eccbc2e44` |

No progress gate is requested. This packet adds no byte window and makes no identity claim.

Answer: a spot fill side credits word `V` with the scaled volume in USD units (its own user for
an unclassified base token; both users, once the fee beyond the builder amount is positive, for a
classified one) and hands its quote record to the distributor without the perp writer's x100, so
spot `T`/`F`/`r`/`U` move by the quote's own words. The same call raises the spot user-volume
words and day lanes and the exchange day window.

Unresolved:

- Running the spot quote `0x3c16680` to fill side `+0x38` with real records, and the data flow
  inside `0x3c0e500` from its two `0x3c11de0` calls to the copy at `0x3c0ef8c` (and where side 0
  gets its record).
- The units of the unscaled spot words against the x100 perp words in the same ledger.
- The vacant paths of the hooked maps; maps with more than one hashed entry.
