# RE-008 #3919: token gas auctions and their ledger rows in node #115's begin_block

- Component ID: exchange (issue #3919, `begin_block` item).
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main with this lane's open PR (gas-auction step). No
  reference source.
- Claim status: the row walk, the precision lookup and its order relative to
  the guard, the kept items, the recorder's arguments and the copies'
  behaviour are observations from running the target's instructions. The
  names (token, pending, previous, amount) are descriptive. That the rows are
  per-token deploy auctions is an inference from the spot token records they
  index; what the recorder then does with a row is the vaults lane's
  [RE-010-node115-vault-ledger-events](../RE-010-node115-vault-ledger-events/)
  and is not run here.
- Scope included: in begin_block `0x54a9c70`, `0x54ac48d..0x54ac702`: the
  option test at `+0x4450` (original `+0x38e0`), the collect `0x3d72dd0`
  with its first-hit call `0x42306f0` and its inlined loop `0x3d72fd0`, the
  timed wrapper `0x422cff0` through its work (as in
  [RE-008-node115-begin-block-gas-auction-restart](../RE-008-node115-begin-block-gas-auction-restart/)),
  the bounds panic, the per-item sink test at `+0xf58`, `Utc::now` through
  slot `0x64e0990`, and the arguments of the recorder `0x51ca4e0`; run from
  the function entry with every other timed phase skipped, on the same day,
  up to the fan-out `0x54aeeef`. The same collect in begin_block copy
  `0x54b66b0` (`0x54b8b72..0x54b8e7a`) and the driver `0x2bdf8f0`
  (`0x2be1dbc..0x2be20ba`), run as segments from the start of their
  gas-auction step.
- Scope excluded: the recorder `0x51ca4e0` itself (recorded with its
  arguments), `Utc::now` (answered with fixed words), the wrapper's observer,
  a zero period, tag words other than 0 and 1, and everything else in
  begin_block.

## Reproduce

Python 3.12, standard library only; the binary is read as data and never
executed.

```sh
P=research/work-items/RE-008-node115-begin-block-token-gas-auctions
python3 -B $P/verify.py --check          # about 15 s; writes nothing
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test begin_block_token_gas_auctions_115
sha256sum -c $P/MANIFEST.sha256          # from the repository root
```

`verify.py --save` regenerates
`src/exchange/tests/data/begin_block_token_gas_auctions_115.tsv`; `verify.log`
is the output of `--check`.

## Method

The world of the gas-auction packet (the new-day world, same day, all step
buckets at `2^62`, the three fixed slots absent), plus, declared inside the
skipped exchange bytes:

- `+0x4450/+0x4458/+0x4460`: `{cap, ptr, len}` of 0x50-byte rows, or
  `cap = i64::MIN` (None). A row is the 0x40-byte auction of the
  gas-auction packet with `+0x30` = token index, plus 5 bytes at `+0x40`
  (pending) and 5 at `+0x45` (previous); the remaining 6 bytes are `0x5a`
  and are checked to stay so.
- `+0xb0/+0xb8`: pointer and length of 0x158-byte token records (filled with
  `0xc3`), the precision byte at `+0x49`.
- `+0xf58`: the sink word (`i64::MIN` = none), `+0x1328`: byte 1,
  `+0x1310`: 24 marker bytes.

The recorder stub checks its arguments: receiver `+0xf58`, the byte
`+0x1328`, the `Utc::now` words, a copy of `+0x1310`, and the row: word 0
`2^63 + 6`, word 1 the presence of the amount (0/1), word 2 the amount's
f64 bits, word 3 the row's index, the 5 previous bytes at `+0x20`, 32 zero
bytes at `+0xc8` and the argument time at `+0xe8`. It logs
`index:previous:amount`.

26 cases: no list, an empty list, one row restarted / skipped / with no
amount / with no sink, the 32-bit divide, a time before 1970, three and five
rows (so that the inlined loop runs after the first hit through
`0x42306f0`), a skipped first row, all skipped, overflowing products, pending
bytes 0 and `0xff`, precisions 0, 1, 22, 23, 25 and 255 on `u64::MAX` and
`10^18`, an amount of `2^53 + 1`, and token indexes out of range on a
restarted row, a skipped row, a row with no amount, and a later row.

## Observations

1. With no list (`cap = i64::MIN`, `je 0x54ac4a3`) nothing is read. Rows
   are visited in order with their index (from 0) as the item's first word.
2. A row with tag 1 looks up its token's precision first: index `+0x30`
   against the token count, else the bounds panic at `0x4230915` /
   `0x3d732cd`, Location `l1/src/spot_meta.rs:119:33`. This happens before
   the guard, so a row whose bucket does not move still stops the block; a
   row with tag 0 is not checked. The amount is converted from u64 to f64
   (correctly rounded: `2^53 + 1` gives `2^53`) and divided by the table
   entry at `0x7cab68 + 8 * precision`. The table's 256 entries are exactly
   repeated multiplication by ten (checked by the script).
3. Guard and restart as in the gas-auction packet (argument time,
   `+0x10/+0x18`, flag `q > old`). When the wrapper returns its flag set
   (`test al, al` at `0x423089b` / `0x3d73167`): `+0x45..+0x4a` takes the 5
   bytes at `+0x40`, only byte `+0x40` is cleared, and the item
   `(index, previous, amount or none)` is kept.
4. In `0x54a9c70`, for each kept item in order, if `+0xf58` is not
   `i64::MIN` (`je 0x54ac5de`, tested per item): `Utc::now` into the time
   buffer and `0x51ca4e0(+0xf58, byte +0x1328, &now, &row, copy of
   +0x1310)`, the row as above. One clock read per recorded row. Then the
   item buffer is freed.
5. Copy `0x54b66b0` and the driver `0x2bdf8f0` run the same collect on the
   original layout (`+0x38e0`) and give the same calls, panics and rows
   after on all 26 cases, but free the items without recording any row and
   without reading the clock.

## Results

26 cases (23 reach the fan-out, 3 stop at the bounds panic), 43 wrapper
calls, 35 with the flag set, 33 rows recorded. 20 functions of the target
executed in `0x54a9c70`'s runs. 26 of 26 segment runs of each other host
give the same line with no row recorded. Vectors sha256 `6cd21c8c...cbb1a96`
(full value in `verify.log`).

Rust: `exchange::begin_block::{TokenGasAuction, TokenGasAuctionRow,
TokenIndexOutOfRange, restart_token_gas_auctions}` (new,
`src/exchange/src/begin_block.rs`, built on `GasAuction::restart`) reproduce
the outcome, the wrapper calls, the recorded rows (with the exact f64 bits)
and the rows after on all 26 lines
(`src/exchange/tests/begin_block_token_gas_auctions_115.rs`). The rules are
those described for `0x42306f0` in
[RE-001-node115-part-foundation-08-proof](../RE-001-node115-part-foundation-08-proof/)
(its Rust projection `node115_packed_millis::restart` is not run here).

Controls in `verify.py`:

| Change | Case | Result |
|---|---|---|
| `je 0x54ac4a3` inverted (no list) | `one` | differs |
| `je 0x54ac5de` inverted (no sink) | `one` | differs |
| `jne 0x4230711` inverted (first row tag 1) | `one-absent-amount` | differs |
| `jne 0x3d72fd7` inverted (loop row tag 1) | `skip-first` | differs |
| `je 0x423089d` inverted (first-hit flag) | `one` | differs |
| `jne 0x3d73169` inverted (loop flag) | `three` | differs |
| unchanged | `five` | same |
| `0x54b66b0`: `je 0x54b8dd3` inverted (no list) | `three` | differs |
| `0x2bdf8f0`: `je 0x2be2013` inverted (no list) | `three` | differs |
| either copy unchanged | `five` | same |

No byte window, identity or gate change is claimed.

## Next question

Run `0x54ac702..0x54ac7f8` (the first dex's `+0x4fc` plus 30 s through
`0x64e0f70` / `0x64e0f78`, already passed through by every run so far) as
its own observation, then the fan-out `0x54aeeef` with the one-worker
registry of the prune packet.
