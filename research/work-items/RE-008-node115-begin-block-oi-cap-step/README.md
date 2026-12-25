# RE-008 #3919: the open-interest-cap step in node #115's begin_block

- Component ID: exchange (issue #3919, `begin_block` item).
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main after merged PR #12134 (`0x54b66b0` scan segment). No
  reference source.
- Claim status: the guard, the scan order, the asset arithmetic, the dex and
  book lookups, the price source, the call arguments and the panic sites are
  observations from running the target's instructions. The step name comes
  from the `lea` of `0x929e54` (34 bytes) at `0x54ab5d7`. Neither
  `0x58f73d0` nor `0x593b2f0` is run here. In
  [RE-008-i3919-begin-block-active-run](../RE-008-i3919-begin-block-active-run/)
  the first selects and cancels the orders, and the second publishes the
  records. An earlier version inferred from the step name that they collect
  and cancel.
- Scope included: in begin_block `0x54a9c70`, the step
  `0x54ab437..0x54abc85` (dex-count check, bucket guard at `+0x4ce8/+0x4cf0`,
  candidate scan, per-candidate lookups and the two order calls, the step
  timer), run from the function entry with every other timed phase skipped,
  on the same day, up to the fan-out `0x54aeeef` or a panic block.
- Scope excluded: the at-cap test `0x44883f0` (run on real bytes in
  [RE-006-oi-cap-at-cap-test-115](../RE-006-oi-cap-at-cap-test-115/)); the
  price routine `0x38bb170`; the orderbook calls `0x58f73d0` and `0x593b2f0`
  (orderbook lane); the phase tracker at `+0x12d8` (kept `None`); the
  other two hosts beyond the step's segment (below); everything else in
  begin_block.
- Also included: the same step inlined in begin_block copy `0x54b66b0`
  (`0x54b7e57..0x54b8627`) and in the driver `0x2bdf8f0`
  (`0x2be106f..0x2be1831`), each run as a segment on the original layout.

## Reproduce

Python 3.12, standard library only; the binary is read as data and never
executed.

```sh
P=research/work-items/RE-008-node115-begin-block-oi-cap-step
python3 -B $P/verify.py --check          # about 10 s; writes nothing
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test begin_block_oi_cap_115
sha256sum -c $P/MANIFEST.sha256          # from the repository root
```

`verify.py --save` regenerates `src/exchange/tests/data/begin_block_oi_cap_115.tsv`;
`verify.log` is the output of `--check`.

## Method

The world of [RE-008-node115-begin-block-new-day](../RE-008-node115-begin-block-new-day/)
(subclassed), with the stored day equal to today and the step's bucket set
per case. Dex rows are copies of the world's 0x510-byte clearinghouse with
`+0x10` (asset count), `+0x50` (index word), `+0x378` and the price rows at
`+0x148` replaced. Book rows at owner `+0x4630` (`{cap, ptr, len}`, 0x200
bytes each, books at `+0x8` with count `+0x10`, 0x120 bytes per book).
Four calls are answered from the case and recorded: the at-cap test, the
price routine (zero = no price), `0x58f73d0` (writes a Vec of order ids into
its fourth argument) and `0x593b2f0` (reads the Vec it receives). The
context's first time word is set to a different second (77) from the
exchange time `+0x60` (25) to tell them apart.

32 cases: the guard at, below and above the current bucket with the 64-bit
divide (2024-01-01) and the 32-bit divide (1970-01-02, `div ecx` at
`0x54ab5b7`); no candidate; an empty dex; price answers 0, 1, `u64::MAX`;
the stored-set mode; out-of-bounds price, book and book-row indexes; two and
three dexes, including swapped and duplicated index words and an index word
that skips a dex; a dex with 10002 assets; no dex; and the checked asset
arithmetic at its overflow edges.

## Observations

1. With no perp dex (`+0x1340` = 0) the step panics at `0x54b58ee`
   (unwrap at `l1/src/dex_registry/clearinghouses.rs:11:29`) before the
   guard: the bucket is not moved even when it would fire.
2. Guard: exchange milliseconds (from `+0x60`, floored at 0) divided by
   `+0x4ce8`; the step runs only when the quotient is above `+0x4cf0`, which
   it then stores (`0x54ab5d0`). Equal and lower quotients skip to
   `0x54abc85` with no call. The bucket is stored before the scan, so it
   stays advanced when the step later panics.
3. Scan: for every dex row in order and every `i < row+0x10`, asset =
   `row+0x50 * 10000 + i` (checked: `pdi.rs:32:14`, `0x54b5407` for the
   multiply, `0x54b5419` for the add), then the at-cap test with
   `(row, asset)`. Every asset of every dex is tested before the first order
   call; true answers are pushed to a Vec<u64> in that order.
4. Per candidate, in push order: `d = asset / 10000`, `k = asset - d*10000`.
   The dex is `d`, not the scanned row: a dex whose index word is 1 at
   position 0 is served by book row 1 and dex 1. Checks in this order: book
   row `d < +0x4640` (unwrap at `perp_dex.rs:34:33`, `0x54b583f`), book
   `k < row+0x10` (`books.rs:19:47`, `0x54af5f2`), dex `d < +0x1340`
   (`clearinghouses.rs:11:29`, `0x54b5870`).
5. Price: if dex `+0x378` is not `i64::MIN`, `0x38bb170(dex+0x148, asset,
   &time, 1)` with the exchange time words `+0x60` (not the context's); a
   nonzero answer is the price. Otherwise, or on zero, word 0 of row `k` of
   the dex's 0x60-byte rows (`+0x150`, bounds `+0x158`, `oracle.rs:438:18`,
   `0x54b58a1`). A nonzero answer is used even when row `k` does not exist.
6. Then `0x58f73d0(book, price, exchange, &mut Vec)` with an empty Vec
   `{0, 8, 0}`, and `0x593b2f0(Vec, d, exchange)` with what it collected,
   also when it is empty. A dex reached twice is handled twice.
7. After the loop the candidate Vec is freed (statically, slot `0x64df4a0`
   at `0x54ab902`; the runs do not check it) and the step timer records the
   name `cancel_aggressive_orders_at_oi_cap` (registry entry `0x51eaff0`);
   a panicking step records nothing.

8. The other two hosts inline the same step on the original layout (fields
   from `0x7c0` up at `-0xb70`): dexes `+0x7c8/+0x7d0`, book rows
   `+0x3ac8/+0x3ad0`, bucket `+0x4178/+0x4180`, the time words through
   `[rsp+0x118]`. Their own call copies are `0x58f6d70`/`0x593a7a0`
   (`0x54b66b0`) and `0x23e4c80`/`0x2419810` (`0x2bdf8f0`); the driver's
   step timer uses the registry-entry copy `0x26d4660`. Their panic blocks
   cite Location records with the same file:line:col (the driver has its
   own records, e.g. `pdi.rs:32:14` at `0x644d990`). Run as a segment from
   the dex-count check (`rbx` = `[rsp+0x18]` = a zeroed state block,
   `[rsp+0x118]` = its time words, both chosen by the script) to the label
   the guard skips to, each copy gives the same line as `0x54a9c70` on all
   32 cases, panics included. The segment bounds are choices of the script,
   not function boundaries.

## Results

32 cases: 19 reach the fan-out, 13 stop in the 7 panic blocks above (every
block at least once); 32 of 32 segment runs of each other host give the same
line. Vectors sha256 `980007ad...cc5195efaa6` (full value in
`verify.log`).

Rust: `exchange::begin_block::cancel_aggressive_orders_at_oi_cap` (new, in
`src/exchange/src/begin_block.rs`) reproduces the outcome, the bucket after,
whether the timer ran, and the full call sequence of all 32 lines
(`src/exchange/tests/begin_block_oi_cap_115.rs`). The test also edits three
lines (a cancel dropped, the stored-set flag cleared, the bucket moved on a
no-dex line) and requires each to fail.

Controls in `verify.py`:

| Change | Case | Result |
|---|---|---|
| `ja 0x54ab5ae` inverted (64-bit guard) | `guard-fire` | differs |
| `jbe 0x54ab5c5` inverted (32-bit guard) | `guard32-fire` | differs |
| `je 0x54ab6e5` inverted (at-cap answer) | `two` | differs |
| `je 0x54ab845` inverted (stored set) | `stored` | differs |
| `mov ecx, 1` -> `0` at `0x54ab859` | `all-oracle` | differs |
| unchanged | `two` | same |
| `0x54b66b0`: `je 0x54b8095` inverted (at-cap) | `two` | differs |
| `0x54b66b0`: `je 0x54b81f5` inverted (stored set) | `stored` | differs |
| `0x54b66b0`: unchanged | `two` | same |
| `0x2bdf8f0`: `je 0x2be12b5` inverted (at-cap) | `two` | differs |
| `0x2bdf8f0`: `je 0x2be1415` inverted (stored set) | `stored` | differs |
| `0x2bdf8f0`: unchanged | `two` | same |

No byte window, identity or gate change is claimed.

## Next question

Run the step `prune_book_empty_user_states` of the same copy
(`0x54abc85..`, bucket `+0x4cf8`) up to its rayon call `0x5b34420`, and record
which books it hands to the closures of
[RE-006-user-states-prune-115](../RE-006-user-states-prune-115/).
