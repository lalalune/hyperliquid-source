# RE-008 #3919: per-user spot dust selection 0x38d9ee0 in node #115's spot period step

- Component ID: exchange (issue #3919, `begin_block` item).
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main after PR #12673. No reference source.
- Claim status: the selection rule, the skipped users, the limits, the
  testnet window and the panics are observations from running the target's
  instructions. "Dust" is an inference from the rule (balances below one
  size unit whose value is at most a fixed amount) and from the ledger
  status text "Spot Dust Conversion" (`src/exchange/src/spot_status.rs`);
  the source name of 0x38d9ee0 is not known. That 0x38d9ee0 is the per-user
  body of the step's parallel collection comes from the call chain read in
  the disassembly (below), not from running 0x3bf6950 with users.
- Scope included: all of 0x38d9ee0 (FDE `[0x38d9ee0, 0x38da9e0)`, 2,816 B)
  with the code it calls: the value conversion 0x434f660, the L1Map insert
  0x3ce4890, Chrono's `Duration::from_secs_f64` 0x15ed960, time addition
  0x162a9a0 and add_days 0x16290d0, the opted-out set search (memcmp).
- Scope excluded: the book's best prices 0x46dfb90 (served by a stub that
  returns the case's bid and ask; its behaviour is RE-006-best-price-22f6370);
  the panic bodies; the rest of 0x3bf6950 (meta clone, collection, and what
  it does with the selection); the B-tree form of a result with more than
  64 tokens; deeper opted-out trees than one leaf.

## How 0x38d9ee0 is reached (static)

- begin_block 0x54a9c70 calls 0x3bf6950 through slot `0x64e78c8` with
  `(out, exchange + 0x80, &now, chain byte, exchange + 0x4648)` (spot period
  gate packet).
- 0x3bf6950 builds, at `rsp+0x280`, the closure
  `(spot clearinghouse, &meta clone, exchange + 0x4648, &chain, &now)`
  (`0x3bf7a61..0x3bf7a8e`) and passes the user states (`+0x378`) to the
  parallel collector 0x3c6e0e0 (`0x3bf7ab5`; RE-001-parallel-nested-3c6e0e0).
- 0x3c6e0e0 -> 0x3d9d790 -> 0x3ec0620 (rayon splitter over 0x70-byte rows)
  -> 0x3915260, which per row calls `0x38d9ee0(out, *env, row + 0x58, row)`
  (`0x3915323`) and keeps the result when `out + 0x18 != 0x8000000000000001`
  (56-byte items, `0x39153a2..0x39153c3`).
- With an all-zero spot clearinghouse (no users), 0x3bf6950 run from its
  entry in the same interpreter returns an empty VecDeque `{0, 8, 0, 0}`
  (2,857 steps; scratch run, not archived).

## Reproduce

Python 3.12, standard library only; the binary is read as data and never
executed.

```sh
P=research/work-items/RE-008-node115-begin-block-spot-dust-select
python3 -B $P/verify.py --check          # about 10 s; writes nothing
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test begin_block_spot_dust_select_115
sha256sum -c $P/MANIFEST.sha256          # from the repository root
```

`verify.py --save` regenerates
`src/exchange/tests/data/begin_block_spot_dust_select_115.tsv`; `verify.log`
is the output of `--check`.

## Method

`verify.py` calls 0x38d9ee0 in the RE-006 whole-call World (allocator,
memcpy, memcmp served; every other function start followed) with
constructed inputs: a 0x600-byte spot clearinghouse (native token `+0x0` tag
1 / `+0x8`, opted-out set root / height / length at `+0x5c8`, one leaf: 20-byte
keys at `+0x8`, length u16 `+0xe6`), a meta clone (universe Vec at `+0x0`,
32-byte rows with the quote token at `+0x8`; token Vec at `+0x18`, 0x158-byte
rows with sz decimals `+0x48`, wei decimals `+0x49`, spot index Vec at
`+0x50`, deploy time `+0x120`), a book holder (Vec at `+0x0` of 0x120-byte
books; 0x46dfb90 is given book `+0xa8`), the chain byte and the exchange
time. Balances are an L1Map in its small form (VecDeque of 32-byte rows
token, total, hold, 0; one case wrapped around the ring) or, for one case,
its B-tree form (leaf: keys `+0x8`, values `+0x60` stride 24, length u16
`+0x16a`). The packed dates the cases use are checked against the target's
add_days 0x16290d0 (`-365`, `+14`, `+13` days from 2024-01-01).

148 cases: the skipped users, the opted-out set (member, other members, a
key that differs in the last byte), native token, token 0, totals 0, below
and at the size unit (with and without a cheap book), hold 1 and a wrapping
hold, missing USDC pair and the second pair, missing bid or ask, odd and
largest mids, the value at and above 1e8 and an overflowing product, every
reachable panic, decimals 19 and 20 and equal, two and mixed balances, the
wrapped ring, the B-tree form, no balances; and chain bytes 2, 3 and 0 against
six deploy times (same instant, a year earlier, 14 days less 1 ns, exactly 14
days, 14 days plus 1 ns and plus 1 s, 13 days, the largest date, a leap
second) at four book prices.

## Observations

1. Users `0x00..00`, `0xee..ee` and `0xfe..fe` (`.rodata` 0x450f10 +
   0x4557b0 and 0x4543c0 + 0x455bb0) and members of the set at spot
   clearinghouse `+0x5c8` give `None` before any balance is read.
2. Per balance in map order: token 0 and the native token (`+0x0 == 1`,
   `+0x8 == token`) are skipped; the token row must exist (else panic
   `l1/src/spot_meta.rs:119:33`); its spot indices are searched in order
   for the first universe row whose quote token is 0 (an index past the
   universe panics `spot_meta.rs:590:25`; no such row skips the balance);
   the book of that index must exist (else panic `l1/src/books.rs:14:16`).
3. With (bid, ask) from the book, a zero side skips the balance; otherwise
   `mid = (bid & ask) + ((bid ^ ask) >> 1)`. The value is 0x434f660(total,
   token, mid): `total * mid / 10^(wei - sz)`, or `total / 10^(wei - sz) * mid`
   when the product overflows, and no selection when that overflows too.
   0x434f660 panics at `spot_meta.rs:1206:57` when `wei < sz` or `10^(wei -
   sz)` overflows (decimals 20); 0x38d9ee0's own check of the same scale
   (block 0x38da927) follows and is not reached on these inputs.
4. The limit is 1e8 for every chain byte other than 2. For byte 2 (Testnet)
   it is 1e11 when `now >= deploy time + 1,209,600 s` (the f64 at 0x4597b8,
   carried through 0x15ed960 / 0x162a9a0 / 0x16290d0, the largest date
   0x4679d0 when the date overflows) and 1e9 before that.
5. Selected when `0 < total < 10^(wei - sz)`, `value <= limit` and
   `hold + total` neither wraps nor exceeds `total` (hold 0). The result is
   the user and an L1Map of `(token, total)` (16-byte rows); none selected
   gives `None`.

## Results

148 cases: 53 selections, 90 `None`, 5 panics. Vectors sha256 in
`verify.log`. Rust: `exchange::spot_dust::select_spot_dust` (new module
`src/exchange/src/spot_dust.rs`) gives every outcome; its testnet window
uses `clock::ExchangeTime::deadline`. The test
`src/exchange/tests/begin_block_spot_dust_select_115.rs` checks all 148
lines and the outcome counts.

Controls in `verify.py` (branch inverted in the target bytes, line compared):

| Jcc | Case | Result |
|---|---|---|
| `je` user zero `0x38d9f2b` | `zero-user` | differs |
| `jne` native tag `0x38da3fa` | `native-skip` | differs |
| `jne` price sides `0x38da4de` | `no-bid` | differs |
| `jne` chain byte 2 `0x38da551` | `c3-new-token-1e9` | differs |
| `jne` equal dates `0x38da786` | `c2-day14-before-1ns-1e11` | differs |
| `je` total zero `0x38da7b5` | `total-zero` | differs |
| `jae` size unit `0x38da7c8` | `total-at-factor-cheap` | differs |
| `ja` value limit `0x38da7d1` | `value-above-1e8` | differs |
| `jb` hold wrap `0x38da7ed` | `held-overflow` | differs |
| `jne` chain byte 2 `0x38da551` | `c3-new-token-1e8` | same |

No byte window, identity or gate change is claimed.

## Next question

Run 0x3bf6950 from its entry with users (the one-worker rayon registry of
the prune packet) to see what it does with the selections (the loop from
`0x3bf7b70`, 0x3dd2ed0, 0x388eaf0, 0x45595b0) and what it returns to
begin_block's loop `0x54acf10..0x54ae021`.
