# RE-004: Which records does the #115 fee selection emit for a user with a fee trial, and what do tags 0 and 1 settle?

- Component ID: `fees` (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `a9b5a57ccc` at packet start.
- Claim status:
  - **observation**: every interpreted record in [cases.tsv](cases.tsv), instruction coverage and
    the mutation results printed by `verify.py`;
  - **inference**: the names "expired" (tag 0) and "no longer beneficial" (tag 1), and reading
    the fourth argument as the day of the run;
  - **unresolved**: listed under Results.
- Scope included: the whole selection `0x54c2af0..0x54c4508` and its instantiation
  `0x54c4510..0x54c5f28` for a user whose stored fee state has a trial, with sub-accounts:
  the trial branch `0x54c3d45..0x54c3ee8`, the sub-account change test `0x54c3f9a..0x54c407b`,
  the user change test `0x54c4158..0x54c4238` and the record stores. Then the link from these
  records to the daily ledger settlement interpreted in `../RE-004-i3913-daily-ledger-settlement`.
- Scope excluded: VIP/MM rows and the staked-amount path (covered by
  `../RE-004-node115-fee-tier-selection-115`; here the lanes are 0 and the level is 0.0), the
  driver's parallel collection, byte identity.

Coordinates are ELF virtual addresses. An FDE range is an unwind extent, not a source boundary.

## Gap

`../RE-004-i3913-fees-rebuild-daily-trial` interpreted the 93 instructions of the trial branch
in isolation and added `daily_trial::select_daily_state`; it left the consumer of the tag and day
words open. `../RE-004-i3913-daily-ledger-settlement` interpreted that consumer (tag 1 moves
ledger word `T` of token 0 into `U`, tag 0 into `scl.token_fees_collected`) and left open where
tags 0 and 1 come from. Neither ran the branch inside the whole function, with the change tests
that decide which accounts receive a record, and the crate had no function that produces the
records of a trial user and its sub-accounts.

## Reproduce

From the repository root, Python 3.12 with capstone 5.0.7, Rust 1.95.0:

```sh
python3 -B research/work-items/RE-004-i3913-selection-trial-records/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test daily_trial_records_emulation
(cd research/work-items/RE-004-i3913-selection-trial-records && sha256sum -c MANIFEST.sha256)
```

`verify.py` never executes the binary and takes about 2 seconds with the controls. It reuses the
harness of `../RE-004-node115-fee-tier-selection-115/selection_emu.py` (its local SSE decoder,
real state reader `0x3c18260` and index lookup `0x3ed25b0`) and adds:

- stored fee states: the fee map lookup `0x4716f00` (argument-checked: tracker `+0xb0`) returns
  0x100-byte entries (word 0 = 1, rates `+0x08`, level `+0x28`, request `+0x30`, saved rates
  `+0x50`, date `+0x70`, factor `+0x78`), which `0x3c18260` copies as target code;
- sub-account lists: `0x4716880` (argument-checked: exchange `+0x3c58`, the user) returns
  `{_, rows, count}` with 64-byte rows and the address at `+0x18`, the layout read at
  `0x54c2d0b..0x54c2d2c` and `0x54c3f18..0x54c3f2d`;
- the day in `ecx` (the fourth argument, saved to `[rsp+0x14]` at `0x54c2b11`).

`--write` regenerates `cases.tsv`; without it the file must equal the regenerated text.
[offline.log](offline.log) holds the outputs.

## Evidence

### Observations: trial branch inside the function

`[rsp+0x2e8]` is the date word (`+0x70`) of the user's state read at `0x54c2c2b` (output at
`rsp+0x278`). With date 0 the record gets tag 2 and day 0 (`0x54c3d4d`, `0x54c3dac`). Otherwise
the stake table is rescanned for level `[rsp+0x60]`, the old request `+0x30` (`rsp+0x2a8`,
`rsp+0x2b8`) is discounted on positive lanes, and:

| condition | tag `+0` | day `+4` | rates | trial words and date |
| --- | --- | --- | --- | --- |
| no lane with `selected - discounted request > 0` (`0x54c3e55`) | 1 (`0x54c3e73`) | `ecx` | selected | none (`r13d` 0) |
| beneficial and `ecx > date`, signed (`0x54c3e64` `jle`) | 0 (`0x54c3e66`) | `ecx` | selected | none |
| beneficial and `ecx <= date` | 2 | 0 (`0x54c3edd`) | NaN-aware minimum | request kept, saved = selected (`0x54c3e88`, `0x54c3e97`), date kept (`0x54c3ee5`) |

The benefit test runs first, so a trial that is past its date but no longer beneficial gets
tag 1. The day compared and stored is the fourth argument; today for the windows is read from
exchange `+0x60` (`0x54c2c3c`). The case "the day argument decides expiry" passes them
different values and the expiry follows `ecx`.

### Observations: which accounts get a record

Every record of one selection carries the user's tag and day; sub-accounts first, in list
order, then the user. Both change tests start with ordered equality of factor (`ucomisd`),
the four rates (`cmpeqpd`) and level. Then:

- sub-account (`0x54c3fff..0x54c407b`): with both dates nonzero, the request, the saved rates
  and the dates must be equal; otherwise it is equal only when both dates are 0
  (`or eax, r13d`);
- user (`0x54c41bd..0x54c4238`): with both dates nonzero, the same comparison; otherwise it is
  equal when its old date is 0 (`test ecx, ecx` at `0x54c4236`). Its new date is 0 or its own old
  date, so with both nonzero they are always equal: the mismatch exit `0x54c4234` is
  unreachable, the one change-test instruction the cases do not reach.

Consequences seen in the records: a sub-account whose own state equals the user's new state
gets no record even under tag 0 or 1 (its ledger is then not settled that day); a sub-account
with the same rates but its own trial date gets a record carrying the user's tag; a stored NaN
in the request or saved rates never compares equal, so such a user gets a record every run;
`-0.0` and `+0.0` request lanes compare equal.

### Interpreted (32 cases, [cases.tsv](cases.tsv))

Each case runs `0x54c2af0` and `0x54c4510` (argument `0xb70` lower) from entry to return. Both
give the same records on every case, and every record (tag, day, rates, level, factor, date,
request and saved words when the date is nonzero, address) equals the independent model in
`verify.py`. 37 records: 6 with tag 0, 8 with tag 1, 23 with tag 2. The reader runs once for the
user and once per sub-account, in that order. All 93 trial-branch instructions and 84 of 85
change-test instructions are interpreted. The cases cover: no trial; retained before and on the
end date; expired the day after; no benefit, also when past the date; equal request lanes; one
beneficial lane; NaN request lanes; negative lanes not discounted; the request discounted with
the selection (three stake-table shapes); signed date compare (`0x80000005`, `0x7fffffff`);
`ecx` against exchange `+0x60`; retained states equal or unequal to the stored one (saved rates,
NaN saved rate, NaN request lane); sub-accounts with default, equal, other-request, signed-zero,
other-date and own-trial states under retained, expired and tag-1 users; a user without a
record; stored rates equal to the selection under tags 0 and 1; factor and level differences.

Controls: each of 10 one-byte mutations of `0x54c2af0` changes the records: benefit test
inverted (`0x54c3e55`), end date exclusive and unsigned (`0x54c3e64` to `jl`, `jbe`), expired tag
stored as 1 (`0x54c3e6a`), retained day stored as 5 (`0x54c3ee1`), lane 2/3 benefit `maxpd xmm4,
xmm4` (`0x54c3e3b`), sub-account new-date test and date equality inverted (`0x54c4009`,
`0x54c4071`), user old-date skip and date equality inverted (`0x54c4239`, `0x54c422f`).

## Implementation and comparison

- `src/node115-fees/src/daily_trial.rs` (MIT, independently written) gains `DailyRecord` and
  `daily_records(selection, user, subs, current)`, the two change tests above over a
  `select_daily_state` result. Existing functions are unchanged.
- New test `src/node115-fees/tests/daily_trial_records_emulation.rs`:
  - `daily_records_replay_the_interpreted_selection`: for each case, `select_daily_state` plus
    `daily_records` with `selection::current_state` as the reader reproduce every record bit for
    bit (32/32 cases, 37 records);
  - `trial_records_drive_the_daily_ledger_settlement`: the same records go through
    `token_settlement::apply_batch` with `T = 1,000` in every account's token-0 cell: tag-0
    accounts add 1,000 each to the collected total, tag-1 accounts end with `U = 1,000`, both
    with `T = 0` and `l` = the day, and every other account keeps `T`.
- Rust mutation controls (each applied to `daily_trial.rs`, test rerun, file restored): a
  one-sided sub-account trial treated as equal, the user ignoring its old trial, trial words
  ignored, trial dates ignored, a bitwise trial compare, factor ignored, level ignored and the
  tag dropped each fail the replay. Making the user use the sub-account rule passes, as the
  unreachable `0x54c4234` predicts.

## Results and limitations

| Measure | Value |
| --- | --- |
| Cases | 32 on each of 2 functions, equal results; 37 records (tags 0/1/2: 6/8/23) |
| Coverage | trial branch 93/93, change tests 84/85 (`0x54c4234` unreachable, argued above) |
| Controls | 10/10 target mutations; 8/8 Rust mutations |
| Model agreement | 32/32 (Python), 32/32 (Rust) |
| outputs SHA-256 | `c73c4f396a25b10eb5970d13a6b2e5f117ca6661629f975f0a34bab72830fda2` |
| `cases.tsv` SHA-256 | `2fe55a9c3c07c79349013b4f60c58506e008625d4a73595165da09df95abee58` |

No progress gate is requested. This packet adds no byte window and makes no identity claim.

Answer: tags 0 and 1 are the trial outcomes of the selection. Tag 1 (the user's tier rates are
now at least as low as the discounted trial request on every lane) returns ledger word `T` of
token 0 to `U`; tag 0 (still beneficial but past its end date) moves it to
`scl.token_fees_collected[0]`; both store the day in field `l` and drop the trial. A retained
trial (tag 2) leaves `T` alone. The same holds for each sub-account that receives a record.

Unresolved:

- The hooks: volume windows are 0 and the level is 0.0 here; VIP/MM/staking interplay with a
  trial is covered only through the earlier packets' separate cases.
- Where the driver's fourth argument comes from was traced only as far as the closure loads in
  `0x5b359e0` (`../RE-004-node115-fee-tier-selection-115`); that it equals exchange `+0x60` is
  not shown here.
- The trial words of a record without a date are stale frame values in the target and are not
  modeled.
- What `T` accumulates (the distributor raises it by its record `+0x70`) is not named here.
