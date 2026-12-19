# RE-008 #3919: the new-day step of node #115 begin_block 0x54a9c70, run from its entry

- Component ID: exchange (issue #3919, `begin_block` item).
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main `86a4a3b155` at packet time. No reference source.
- Claim status: the branch conditions, the call order, the cutoff, the window
  contents and the row words are observations from running the target's own
  instructions. "New day", "cutoff", "window" and the
  `VecDeque::partition_point` + `split_off` source shape are inferences that
  agree with all 89 vectors.
- Scope included: begin_block `0x54a9c70` from its entry to the first rayon
  fan-out call at `0x54aeeef` (`0x5b95470`), or to the chrono panic block
  `0x54b5b2e`. All timed phases are skipped. Inside this range: the new-day
  step `0x54acd33..0x54acdf4` and `0x54acba9..0x54acd2e`, the dex window
  rebuild `0x44732a0` and the spot window rebuild `0x3bfa110` up to their
  rayon visits, the shared rebuild `0x3ceb880` (small form) and chrono's
  add-days `0x16290d0`.
- Scope excluded: the rayon visits of the user states (`0x3ec18c0` from
  `0x44732a0`, `0x3ddbb40` from `0x3bfa110`), which are recorded but not
  run; the B-tree form of the windows (first word `i64::MIN`); more than one
  perp dex; the writer of `+0x6c`; the phase tracker at `+0x12d8` (`None`
  here); every timed phase and everything after `0x54aeeef`.

## Reproduce

Python 3.12, standard library only. The binary is read as data and never
executed; the run uses `tools/x86_115.py` through the RE-006 and RE-008 world.

```sh
P=research/work-items/RE-008-node115-begin-block-new-day
python3 -B $P/verify.py --check          # about 11 s; writes nothing
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test begin_block_new_day_115
sha256sum -c $P/MANIFEST.sha256          # from the repository root
```

`verify.py --save` regenerates `src/exchange/tests/data/begin_block_new_day_115.tsv`.
`verify.log` is the output of `--check`.

## Method

The world is the engine-copy world of
[RE-006-node115-engine-copy](../RE-006-node115-engine-copy/) as used by
[RE-008-node115-begin-block-funding-guards](../RE-008-node115-begin-block-funding-guards/):
exchange fields from `0x7c0` moved by `+0xb70`, the skipped bytes poisoned,
one perp dex (clearinghouse `0x510` bytes at `+0x1338`, count `+0x1340`),
`clock_gettime` answered with a constant. Additions, each needed to reach the
fan-out:

* Context words 1 and 2 (`ctx+8`, `ctx+0x10`) point to 12-byte times equal to
  the exchange time. `0x54ac263` reads the first, `0x54acdf9` the second.
* `+0x12d8` = `0x8000000000000001` (`None`), declared inside the poisoned gap.
  With `Some` the target calls the phase tracker `0x5b298d0(+0x12d8, i)` with
  i = 0, 1, 2, 3, 4, 5 around the phases; the hook stops the run if it is ever
  reached.
* Period `2^62` at `+0x4cc8`, `+0x4cd8`, `+0x4ce8`, `+0x4cf8`; tag 2 (absent)
  at the gas-auction slots `+0x4570`, `+0x45b0`, `+0x45f0`. No timed phase
  runs; the step-timer registry entry `0x51eaff0` and the observer
  `0x1547530` are recorders and the run requires that none was called.
* Clearinghouse `+0x4fc` holds today's date: `0x54ac7f2` converts it with
  `0x16290d0`, which panics on the zero date.
* `0x5bbd780` (rayon `WorkerThread::current`) returns a registry with one
  thread; `0x3ec18c0` and `0x3ddbb40` are recorded as `dex_users` and
  `spot_users`.

Windows are written in the small form `{cap, ptr, head, len}` of 24-byte
entries `(i32 key, u64 a, u64 b)` at dex `+0x2f8` and at exchange
`+0x80+0x4d0` (the spot clearinghouse, `0x3bfa110` checks `rdi = exchange+0x80`).
The second word is `a ^ 0xffff` and is checked to move with the first. Dex
rows: Vec `{cap +0x148, ptr +0x150, len +0x158}` of 0x60-byte rows, word j of
row i set to `0x1000*(i+1)+j`. Calendar dates for the vectors come from the
target's own `0x16290d0` (`(packed date, days) -> packed date or 0`); the Rust
side computes the cutoff independently.

## Observations

1. The step is reached on every block. Without a tracker it tests
   `dword[+0x6c] < dword[+0x60]` (signed, `0x54acd4e`, `jge 0x54acd51`
   skips). Both are packed chrono dates; `+0x60` is today.
2. When the stored day is earlier, `0x54acd57` passes today and `-20` to
   slot `0x64e0aa0` (`0x16290d0`, add days). A zero result goes to
   `0x54b5b2e`: panic `` `NaiveDate - TimeDelta` overflowed `` (`0x465a95`, 34
   bytes) at chrono `src/naive/date/mod.rs:2061:38` (Location `0x63fc148`).
   The source is therefore `today - TimeDelta::days(20)`.
3. After a lazy global (`0x64f01c0`, Once at `0x64f01d8`) the loop
   `0x54acd8b..0x54acdc6` calls slot `0x64e78b8` = `0x44732a0(dex, cutoff)` for
   every perp dex in registry order, then `0x54acdd6` calls slot `0x64e78c0` =
   `0x3bfa110(exchange+0x80, cutoff)`. This settles the "u32 argument of
   unknown meaning" of
   [RE-007-node115-risk-spot-keyed-refresh](../RE-007-node115-risk-spot-keyed-refresh/):
   it is the packed cutoff date.
4. Both callees rebuild their window through `0x3ceb880` and replace it. The
   result keeps the entries from the binary-search partition point of
   `key < cutoff` (signed: key `0xfffe0015` is dropped) to the end, in their
   order, in a new buffer whose capacity equals the kept count, head 0. With
   unsorted or wrapped input the kept suffix is exactly what std's
   `VecDeque::partition_point` (front slice, or back slice when its first
   element satisfies the predicate) followed by `split_off` gives, for example
   `unsorted7` keeps 2 of 7 and `unsortedwrap` 1 of 5. Then each callee starts
   its parallel user visit.
5. `0x54acba9` repeats the date test (`jge 0x54acbb4` skips). If the day is
   still new, every dex row (stride 0x60, `0x54acc10..0x54acd2e`, unrolled by
   four) gets word 1 = word 0, word 5 = word 4, word 9 = word 8.
6. begin_block does not write `+0x6c` anywhere in `0x54a9c70..0x54b66a6`:
   nine instructions read it, and no non-stack store at offsets
   `0x58..0x6f` other than the row copy `0x54accab` (row pointer) exists. The
   step therefore repeats on every block until another writer advances it.

## Results

`verify.py`: 89 cases, 49 take the new-day step, 2 stop at the chrono panic
(`min+5`, `min+19`, today 5 and 19 days after the earliest representable date;
`min+20` runs with the cutoff equal to that date), 87 reach the fan-out. Ten
values of today (2024-01-01, the 20-day edges, 2024-02-29, 2024-03-01,
2024-03-21, 2024-12-31, 2025-03-01, 2023-12-31) times five stored days
(yesterday, 400 days back, zero, today, tomorrow); ten window shapes (empty, all
below, all above, duplicates, wrapped, three unsorted including wrapped and
back-slice cases, a negative key) with and without a new day; 0 to 9 rows.
Vectors sha256 `1f92e63c...0a43c` (full value in `verify.log`).

Rust: `exchange::begin_block::begin_block_new_day` (with `DayWindow`, `NewDay`)
in `src/exchange/src/begin_block.rs` gives the same outcome, cutoff, call
order, both windows (capacity and entries; head 0 after a rebuild) and rows
for all 89 lines (`src/exchange/tests/begin_block_new_day_115.rs`, deques
built with the target's capacity and head). Its test also edits two committed
lines and requires each to fail.

Controls in `verify.py`, each rerunning one case with a patched target:
inverting `jge 0x54acd51` changes `0-prev` and `0-same`; inverting
`jge 0x54acbb4` changes `rows3-same` (rows rotate without a new day);
`-21` instead of `-20` at `0x54acd58` changes `0-prev`; rewriting `-20`
unchanged leaves it the same.

No byte window, identity or gate change is claimed.

## Probe notes (not pinned by verify.py)

Running the timed phases themselves stops in `tools/x86_115.py` at the locked
byte compare-exchange `0F B0` at `0x54aa79e` (step-timer registry lock,
`0x64efc58`) and at `lock xadd` `0F C1` in std's environment lock
(`0x5c819f4`). With those two decoded and the timer registry recorded,
`distribute_funding`, `update_funding_rates` and
`cancel_aggressive_orders_at_oi_cap` each ran to the fan-out on the empty
world; `prune_book_empty_user_states` reaches rayon. The shared tool is pinned
by four other packets and was not changed.

## Next question

What does `0x3ec18c0`'s per-user visit do with the cutoff (the dex users at
clearinghouse `+0x68/+0x70`), and which writer advances `+0x6c`?
