# RE-007: who writes the #115 oracle daily price (slot word +0x08), and when it rolls

- Component ID: risk (task RE-007, acceptance issue #3916; `l1/src/clearinghouse/oracle/oracle.rs`
  daily reference of the price band).
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: repository base 220f39bb56; no reference source used, nothing copied.
- Claim status: observation (two static censuses of the #115 code; 108 slice runs and 22 blocks
  in 7 sequences interpreted on the #115 bytes, with 10 instruction mutation controls) and
  implementation (`clearinghouse::oracle_write::roll_daily`, which reproduces every row; 5
  model mutants each fail the replay). Names are inferences; the unknowns are listed at the end.
- Scope: the slot word +0x08 (`daily`) of the 0x60-byte oracle rows that the band check of the
  write loop 0x2d193f0 reads ([price-write packet](../RE-007-i3916-risk-oracle-price-write/README.md)).
  No byte window is registered and no gate changes.

## Reproduce

```sh
python3 research/work-items/RE-007-i3916-risk-oracle-daily-roll/verify.py
cargo test --offline --locked --manifest-path src/clearinghouse/Cargo.toml --test oracle_daily_roll_115
python3 research/work-items/RE-007-i3916-risk-oracle-daily-roll/model_mutants.py
```

Python 3.12.3, capstone 5.0.7, `tools/x86_115.py` (`load_image` refuses any file but the pinned
#115 binary), Rust 1.95.0. `verify.py` runs in about 11 s. `emulate.py --write` regenerates
`vectors.tsv` and `sequences.tsv`. Raw output: `offline.log`. No node process is executed.

## Evidence

**Writers of the daily word.** Two censuses, both re-derived by `verify.py`:

- Census A, over the 16,279 FDEs that contain a 0x60-stride idiom: every `mov r, [b+d]`
  followed by `mov [b+d+8], r` on the same base. 143 such pairs exist in 50 FDEs; only three
  FDEs have them at `d`, `d+0x20` and `d+0x40` (the three slots of a row): the begin_block
  copies 0x2bdf8f0, 0x54b66b0 and 0x54a9c70, 15 pairs each (a remainder loop of one row and a
  loop unrolled by four rows).
- Census B, over the 645 FDEs that contain the `asset % 10000` constant `0x346dc5d63886594b`:
  stores through the stride-0x60 row index (the tracker of the
  [row census](../RE-007-i3916-risk-oracle-row-census/README.md)). Only 0x446bf60 (asset
  registration, `oracle.rs:110`) stores +0x08/+0x28/+0x48, from the same register (`r14`) it
  stores at +0x00/+0x20/+0x40 (0x446c120..0x446c158): a new row starts with `daily == px` in
  all three slots. 0x38bb330 stores only +0x20/+0x30/+0x38.
- The price writers 0x2d193f0, 0x5180e40, 0x38bb330, 0x38ba5d0 and 0x38bb870 have no
  non-stack qword store at +0x08, +0x28 or +0x48 (the same filter finds the roll's stores
  0x2be2607..0x2be2653 in 0x2bdf8f0).

Census B's tracker does not resolve the slot pointers of 0x2d193f0 (which is why the third
bullet checks the named writers directly). Deserializers of the oracle are not covered by
either census; these censuses are pattern scans, not a proof that no other writer exists.

**The roll.** In each begin_block copy, the slice from the second new-day test to the join
(0x2be254c..0x2be28ee in 0x2bdf8f0, 0x54b934c..0x54b96d3 in 0x54b66b0, 0x54acba9..0x54acdf4 in
0x54a9c70) makes no call. If `dword[state+0x6c] < dword[state+0x60]` (signed, `jge` skips) it
walks the perp-dex Vec (pointer/length at state +0x7c8/+0x7d0, +0x1338/+0x1340 in 0x54a9c70) of
0x510-byte clearinghouses, and for every row of the oracle rows Vec (clearinghouse +0x150
pointer, +0x158 length) copies word 0 to word 1, word 4 to word 5 and word 8 to word 9: each
slot's `daily = px`. `vectors.tsv` runs all three slices live on 36 states each (12 day tests
including the signed edges `0x7fffffff` vs `0x80000000`, 0 to 5 perp dexes, 0 to 17 rows per
dex): the three copies give identical rows, every byte that changes is a daily word ("stray"
0), and the result is either every slot rolled or nothing changed. The new-day step of
0x54a9c70 was already run with one perp dex by
[RE-008-node115-begin-block-new-day](../RE-008-node115-begin-block-new-day/README.md); this
packet adds the primary copy 0x2bdf8f0, the twin 0x54b66b0 and several perp dexes.

**What sets +0x60 and +0x6c.** A byte census finds exactly three stores to `+0x6c`, one in the
caller of each copy: 0x2bdf2ce in State::begin_block 0x2bdf270 (calls 0x2bdf8f0 at 0x2bdf499),
0x54838bf in 0x5483850 (calls 0x54b66b0) and 0x5483fbf in 0x5483f50 (calls 0x54a9c70). Each
copies the 12-byte time at +0x60 to +0x6c and the block time to +0x60 only when the block time
is strictly later (date word signed, then seconds, then nanos; 0x2bdf29e..0x2bdf2db). The
0x548xxxx copies are modelled by `node115-checkpoint-clock-text` (`advance_for_replay`) and
`node115-abci` (`BeginBlockGuard`); 0x2bdf270 is run here.

**Sequences.** `sequences.tsv` runs 0x2bdf270 live from its entry (rdi state, rsi block time)
to the first of 0x2bdf482 (bucket advanced: begin_block will be called), 0x2bdf819 (not
called) or 0x2bdf889 (simulate_panic; never reached), then, when the body is due, the roll
slice of 0x2bdf8f0 on the same state. Before every block each slot's `px` is set to a new value
(the price writes themselves are the price-write packet's). Seven sequences, 22 blocks, 16
bodies, 6 rolls:

- `cross-1s` (1 s buckets): the first block after midnight rolls with that block's prices
  (prices written later on the new day are not the daily reference); the next blocks do not.
- `stalled`: a block whose time is not later keeps +0x60/+0x6c and its bucket does not
  advance, so begin_block is not called; there is no repeated roll.
- `missed-7s` (7 s buckets, which do not divide a day): the first block after midnight falls in
  the bucket of the last block before it, so begin_block is skipped there while +0x6c already
  takes the old day; the next body sees +0x6c and +0x60 on the same day and **that day's roll
  never happens**. The daily price stays at the previous value until the next midnight.
- `hourly`: a year boundary and a two-day gap each roll once (with an empty perp dex in the
  middle of the Vec).
- `bucket-ahead`: a stored bucket above the clock suppresses every body, so no roll.
- `stale-prev`: a stored +0x6c three days back does not cause a roll, because a later block
  time first moves +0x60 (same day) into +0x6c.
- `sub-ms`: a time later only in nanoseconds still moves +0x60 into +0x6c.

Whether a `missed-7s`-like configuration occurs depends on the bucket length at state +0x4198,
which this packet does not establish.

**Mutation controls** (`emulate.py --self-test`, edits of the #115 code in the interpreter's
copy, each changes at least one row): in 0x2bdf8f0 the day test `jge` -> `jl` at 0x2be255c
(33 rows) and -> unsigned `jae` (4), the remainder store displacement at 0x2be260b (22), the
unrolled store at 0x2be26c8 (16), the dex stride at 0x2be25a0 (halts); the day test in
0x54b66b0 (0x54b935c, 33) and 0x54a9c70 (0x54acbb4, 33); in 0x2bdf270 the time compare `ja` ->
`jae` at 0x2bdf2b9 (1), the bucket `jbe` -> `jb` at 0x2bdf47c (6) and the +0x6c store
displacement at 0x2bdf2ce (22).

## Implementation and comparison

`src/clearinghouse/src/oracle_write.rs` adds `roll_daily(last_day, today, dexes)`.
`tests/oracle_daily_roll_115.rs` replays all 108 slice rows (rolled or untouched, copied-slot
count, price and stamp words unchanged) and all 22 blocks (body, +0x60, +0x6c, stored bucket and
every daily price), with a test-local clock and bucket rule taken from the observed 0x2bdf270
code (the same rule as `node115-abci`'s `BeginBlockGuard`). `model_mutants.py` applies 5 edits
to `roll_daily` (non-strict and unsigned day test, slot 2 skipped, first dex only, stamp
refreshed); each fails the replay.

## Results and limitations

- Behaviour-relevant result: the daily reference of the band is each slot's own price as it
  stood when the first begin_block body of a new UTC day (by the block time) ran; a new asset
  starts with `daily == px`. A day whose first block does not advance the begin_block bucket
  has no roll.
- Not established: the bucket length in practice, the oracle deserializers' writes, and
  whether any writer outside both censuses touches +0x08. The sequences skip every other
  begin_block phase; whether one of them also writes the rows is not checked here.
- `exchange::begin_block::begin_block_new_day` (RE-008) also rotates the rows; both models agree
  on rows, and no code is shared between the crates.
