# RE-004: What does the #115 fee distributor add to ledger word `T`?

- Component ID: `fees` (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `fdeb3d63f5` plus the open lane commit for
  `../RE-004-i3913-selection-trial-records` at packet start.
- Claim status:
  - **observation**: instruction bytes, FDE extents, the absence of stores to the quote output in
    the fee pass, and every interpreted output in [cases.tsv](cases.tsv);
  - **inference**: the name "trial surcharge" for quote word `+0x70`, and reading word `+0x00`
    as the referral tag;
  - **unresolved**: listed under Results.
- Scope included: the open item of `../RE-004-i3913-selection-trial-records` ("what `T`
  accumulates; the distributor raises it by its record `+0x70`"): the perp path from the quote
  `0x3c15ba0` through the fee pass copy to the volume writer `0x44896f0`, its record build
  `0x4489b30..0x4489d88`, the scaler `0x46a6860` and the distributor `0x3c1ae50`.
- Scope excluded: the spot caller `0x3c10000` (its record is cited statically below, not run);
  the fee pass `0x44859a0` (only its quote call and copy are cited); the vacant path of the user
  map (every user is present); HIP-3 DEX paths of `0x44896f0` (covered by
  `../RE-004-i3913-volume-writer-scale-table`); byte identity.

Coordinates are ELF virtual addresses. An FDE range is an unwind extent, not a source boundary.

## Reproduce

From the repository root, Python 3.12 with capstone 5.0.7, Rust 1.95.0:

```sh
python3 -B research/work-items/RE-004-i3913-perp-fill-trial-ledger/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test perp_fill_trial_ledger_emulation
(cd research/work-items/RE-004-i3913-perp-fill-trial-ledger && sha256sum -c MANIFEST.sha256)
```

`verify.py` never executes the binary and takes about 3 seconds with the controls. It reuses
the window fixture of `../RE-004-node115-volume-maker-lane-115/verify.py`, the ledger fixture and
hooks of `../RE-004-i3913-referral-ledger-writers/verify.py`, and the quote fixture of
`../RE-010-node115-netting-fees/quotes.py` (run on its own interpreter,
`tools/risk_position_update115.py`). `--write` regenerates `cases.tsv`, which the Rust test reads;
without it the file must equal the regenerated text. [offline.log](offline.log) holds both
outputs.

## Evidence

### 1. The quote reaches fill side `+0x30` unchanged (static; 6 facts, 1 scan)

`0x44859a0` passes `rsp+0x2a0` as the quote's output (`0x4485d51` `leaq 0x2a0(%rsp),%rdi`,
`0x4485d69` `callq 0x3c15ba0`) and copies 0x88 bytes from there to side `+0x30`
(`0x4486320` `addq $0x30,%rbp`, `0x4486324` `movl $0x88,%edx`, `0x448632c`, `0x4486334` memcpy
slot `0x64df508`). A capstone scan of the whole FDE `0x44859a0..0x448678d` finds 13 operands in
`rsp+0x2a0..+0x327` (`0x4485d51` ... `0x4486753`), none with write access.

### 2. The record that `0x44896f0` builds (static; 30 facts)

With `r15` = the side (`0x448973b`):

| record (`rsp+0x90`) | source | quote word |
| --- | --- | --- |
| `+0x00` flag | 1 if side `+0x30` = 1 (`0x4489b76`, `0x4489b91`), else 0 | `+0x00`; 2 skips both credits (`0x4489b34`, `0x4489b38`) |
| `+0x08`, `+0x10` | side `+0x38`, `+0x40..+0x54` | referral amount, referrer |
| `+0x28..+0x38` | side `+0x58` (capacity or `i64::MIN`), a fresh copy of the rows, side `+0x68` | builder share list |
| `+0x40`, `+0x48` | side `+0x70`, `+0x78..+0x8c` | builder amount, builder |
| `+0x60`, `+0x68` | side `+0x90`, `+0x98` (`0x4489ba1`) | debit, rebate |
| `+0x70` | side `+0xa0` (`0x4489cc2`, `0x4489d37`) | `+0x70`, the trial surcharge |

`0x46a6860` writes `100 * input +0x70` to `+0x70` (`0x46a6899`, `0x46a6910..0x46a691b` `mulq`/`jo`,
`0x46a695b`), and `0x3c1ae50` adds record `+0x70` to cell word 5 (`T`, `0x3c1af42..0x3c1af52`) and,
for flag 1, subtracts it again from `debit - rebate` before adding to `F` (`0x3c1afab`).

The spot caller builds the same record without the scaler (static only): with `r15` = the spot
side (`0x3c1060b..0x3c10613`, kind at `+0x38`, `0x3c10637`), record `+0x60/+0x68/+0x70` are side
`+0x98/+0xa0/+0xa8` (`0x3c1095f`, `0x3c10966`, `0x3c10aa0` to `rsp+0x128/+0x130/+0x138`) and
`0x3c10bc9` passes `rsp+0xc8` to `0x3c1ae50`. That the spot side holds the spot quote at `+0x38`
is not shown here.

### 3. Interpreted (26 cases, [cases.tsv](cases.tsv))

Each case runs `0x44896f0(DEX, fill, side, fee state)` from entry to return on a plain DEX with
the fill date present in both windows.

- **Target code:** the writer, `0x3c1a3f0`, `0x46a6860`, `0x3c1ae50`, `0x3c1a250`, the ledger
  entries `0x3cd7aa0`/`0x3f14bc0` with their conversions and B-tree code, the second map code
  and the window code: 40 functions, 3,262 distinct instructions (401 of `0x44896f0`, 79 of
  `0x46a6860`, 255 of `0x3c1ae50`). Of the 127 instructions in `0x4489b3e..0x4489dbd`, 117 run;
  the other 10 are the share-capacity error call `0x4489bda..0x4489bdf` and the negative-amount
  branch `0x4489c0d..0x4489c25` of the volume computation placed there.
- **Hooked:** the fee-state user map (hash `0x4717440` with keys at state `+0xe8/+0xf0`, probe
  `0x3ee6280`, `0x4717c50` and the keyed entry `0x4718060`, occupied entries only, each checking
  its arguments and user key), the DEX user map (hash with DEX `+0x98/+0xa0`, probe `0x3ee6740`,
  entry `0x4717ed0`), the allocator slots, memcpy/memmove/memset/memcmp, the report slot
  `0x64e4ea8` (logged) and the panic slots, including `0x64df830` of the scaler (stop the case).

Five cases take the side record from the quote itself: `0x3c15ba0` runs with the
`quotes.py` fixture and its output bytes are placed at side `+0x30`. Quote results
(debit, rebate, trial):

| quote case | debit | trial | `T` gain |
| --- | --- | --- | --- |
| trial, referred (cross lane) | 854,999 | 474,999 | 47,499,900 |
| trial, not referred | 1,000,000 | 500,000 | 50,000,000 |
| trial, add lane, notional 123,456,789,000 | 164,197,528 | 93,827,159 | 9,382,715,900 |
| trial whose saved rates are below the active ones | 760,000 | 0 | 0 |
| no trial | 380,000 | 0 | 0 |

Every case equals the independent model in `verify.py` in every user's ledger (kind and rows,
all six words), the second map at state `+0x138` and the report Locations in order:

- side record word 2: no ledger changes (only the DEX volume windows);
- otherwise `V += ` the extra credit amount (9,259,259 here), then `T += 100 * trial`; with word
  1, `F += (100 debit - 100 rebate) - 100 trial` (each borrow reports `0x6487478` and gives 0),
  `r += 100 * referral` and the referrer's `U += 100 * referral` (a self-referral adds both to one
  cell; a zero referral still creates the referrer's cell); without word 1, `F` and `r` stay;
- `T` saturates with one report `0x6487460`; a trial or debit above `u64::MAX / 100` panics in
  the scaler after the extra credit;
- builder rows get `floor(numerator / 100000 * 100 amount)` through `0x3c1a250` (`U` and the
  second map), a row above 1.01 is skipped, the builder gets the rest; amount 0 credits nobody;
- only the fill's token cell changes (token 5 among 0/3/5/9); every touched cell follows the
  entry policy (a tree of 31 rows becomes a deque, a deque of 64 rows without the key becomes a
  tree, a tree of 40 stays); side 1 credits the side-1 user.

Controls: each of 9 one-byte mutations changes the outputs: record `+0x70` read from quote
`+0x68` (`0x4489cc5`), the flag test inverted (`0x4489b79`), gross/rebate one word later
(`0x4489ba5`), kind 2 not skipped (`0x4489b37`), the trial multiplied by 101 (`0x46a6911`),
the scaler's protocol word from `+0x68` (`0x46a689c`), `T` gaining the rebate (`0x3c1af45`), `T`
computed from word `F` (`0x3c1af49`), `F` subtracting itself instead of the trial (`0x3c1afad`).

## Implementation and comparison

- New `src/node115-fees/src/fill_settlement.rs` (MIT, independently written):
  `FillQuoteRecord` (the 0x88-byte side record by the offsets above) with
  `distribution_record`, `FeeUsers` (user index of `UserEntry` values with the
  `token_settlement::TokenStates` ledger and the second map) with `cell`, `credit` and
  `distribute`, and `settle_perp_fill` (extra credit, `FeeDistributionRecord::scale_x100`,
  distribution). Existing APIs are unchanged. It writes the same `UserEntry` values that
  `token_settlement::apply_batch` settles, so a fill and the daily settlement compose.
- New test `src/node115-fees/tests/perp_fill_trial_ledger_emulation.rs`:
  - `settle_perp_fill_replays_the_interpreted_writer`: decodes each side record from its bytes
    and reproduces all 26 cases (ledger kinds and rows of all six users, second map, report
    Locations, the two panics);
  - `quote_cases_carry_the_trial_surcharge_into_t`: `T` gains exactly 100 x quote `+0x70` in the
    five quoted cases;
  - `held_trial_surcharge_is_settled_by_the_daily_records`: after the referred trial fill, a
    tag-1 record returns the held 47,499,900 to `U`, tag 0 moves it to
    `token_fees_collected[0]`, tag 2 leaves the cell alone.
- Rust mutation controls (each applied to `fill_settlement.rs`, test rerun, file restored):
  protocol from the rebate, `F` keeping the trial, `T` not credited, every non-2 tag referred,
  tag 2 settled, no extra credit and the referrer not credited each fail the tests (7/7).
- `src/exchange/src/perp_distribution.rs` (`credit_perp_fill`) maps the same quote fields
  (`protocol: charge.fees.trial`, `gross: debit`) into the separate `credit::FeeLedger`; this
  packet does not change it.

## Results and limitations

| Measure | Value |
| --- | --- |
| Static | 7 FDE extents, 36 instruction facts, 13 quote-output operands without a store |
| Cases | 26 (24 return, 2 scaler panics), 5 with the record from `0x3c15ba0` |
| Target code run | 40 functions, 3,262 distinct instructions |
| Model agreement | 26 / 26 (Python), 26 / 26 (Rust) |
| Controls | 9 / 9 target mutations, 7 / 7 Rust mutations |
| outputs SHA-256 | `f576416967d1860d943dd49afdcf7144c47eb8a7dba2b7fa7a505be5f1bb7341` |
| `cases.tsv` SHA-256 | `77e225b6a3e78940fea9425683a0b4979682656ab7d0d5feeb7a076c61673663` |

No progress gate is requested. This packet adds no byte window and makes no identity claim.

Answer: on a perp fill, ledger word `T` of the fill's collateral token gains 100 times quote
word `+0x70`, the trial surcharge that the quote adds to the debit of a user with a stored trial
date (debit = fee + trial in all five quoted cases; 0 outside a trial and when the saved rates
are below the active ones), and `F` gets the rest of the net fee without it. The
daily settlement then returns that held amount to `U` when the trial brought no benefit (tag 1)
or gives it to the protocol when a beneficial trial expires (tag 0).

Unresolved:

- The spot path: `0x3c10000` passes side `+0xa8` unscaled as record `+0x70` (static); running it
  and showing that its side holds the `0x3c16680` quote at `+0x38` is the next step.
- The vacant path of the user maps (`0x4717c50`, `0x4718060` inserting a new user) is hooked.
- Word `C` (`+0x10`) still has no interpreted writer.
