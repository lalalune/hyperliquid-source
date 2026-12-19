# RE-008 #3919: begin_block 0x54a9c70 prices and sizes the spot dust conversion order

- Component ID: exchange (issue #3919, `begin_block` item).
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main after PR #12744. No reference source.
- Claim status: the group sum, the skip conditions, the price, the size, the
  value cap and the order arguments are observations from running the
  target's instructions. That 0x54c9200 places an order is an inference from
  its arguments (spot pair, price, size) and from the "Spot Dust Conversion"
  ledger status (`src/exchange/src/spot_status.rs`); 0x54c9200 is not run.
- Scope included: begin_block's loop `0x54acf10..0x54ae021` from the spot
  step's return up to the first group that is not skipped: the group sum
  0x4e36790, the pair search, the book bounds check, round 0x63efe40, the
  spot tick 0x5a01310, the lot split 0x434f580, the overflow and cap checks,
  the spot clearinghouse calls before the order (0x3bf61d0 twice, 0x3bfc7e0;
  run, their effects not checked) and the three bounds panics.
- Scope excluded: the spot step 0x3bf6950 itself (stubbed with the map form
  of RE-008-node115-begin-block-spot-dust-collect); the best prices 0x50eb1a0
  (stubbed per book; RE-006-node115-orderbook-best-prices); the order
  0x54c9200 and everything after it (fills, the distribution to users,
  0x3bfc100); what 0x3bf61d0 / 0x3bfc7e0 / 0x3bfc100 change in the spot
  clearinghouse; the zero-lot path after its first call; the fixed-tick
  lookup of 0x5a01310 (its index is empty here); groups after the first one
  that is not skipped.

## Reproduce

Python 3.12, standard library only; the binary is read as data and never
executed.

```sh
P=research/work-items/RE-008-node115-begin-block-spot-dust-order
python3 -B $P/verify.py --check          # about 8 s; writes nothing
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test begin_block_spot_dust_order_115
sha256sum -c $P/MANIFEST.sha256          # from the repository root
```

`verify.py --save` regenerates
`src/exchange/tests/data/begin_block_spot_dust_order_115.tsv`; `verify.log`
is the output of `--check`.

## Method

`verify.py` calls begin_block 0x54a9c70 from its entry in the world of
RE-008-node115-begin-block-spot-period-gate. The gate is due for every chain
byte: the previous time is the day before at 00:01:25 and now is 00:00:25.
The slot `0x64e78c8` (0x3bf6950) is served by a stub. It writes the case's
groups into `out` as a small L1Map: 40-byte rows (token, inner map), inner
rows of 32 bytes (user `0x10+j` repeated, amount). The spot meta at exchange
`+0x90` holds the universe (32-byte rows: base token, quote token) and the
tokens (0x158-byte rows: sz `+0x48`, wei `+0x49`, spot index Vec `+0x50`).
The spot books are at `+0x4648` (0x120-byte rows; `+0x110` holds the row's
index); 0x50eb1a0 returns the case's bid and ask for book `+0xa8`.

The run stops at the entry of 0x54c9200, at 0x3bf61d0 called from 0x54ad602
(the zero-lot path), at 0x54ae021 (every group skipped), or at a panic block.

75 cases cover:
- zero, one and two lots, with and without a remainder; one user; an empty
  group; a sum that wraps and one that reaches 2^64 - 1;
- no bid or no ask; mids 1, 2, 3, 5, 199,999, 200,000, 2^60 and 2^64 - 1;
- a value that fits and one that wraps; token decimals 0/6 and 4/4;
- chain bytes 3, 0 and 2 against both caps for tokens 1 and 2 (below, at and
  above, with the price one tick apart);
- the first pair with quote token 0, no such pair, no spots;
- several groups (skipped, zero-lot and order first), no groups;
- the token, spot and book panics.

## Observations

1. Groups are visited in token order (ring rows or tree iteration
   0x51e06d0). Per group, 0x4e36790 sums the amounts. A sum that wraps skips
   the group before any book is read (`sum-wraps`; `jne` at 0x54ad254).
2. The token row must exist (0x54af604 panics). Its spots are searched in
   order for the first universe row whose quote token is 0. An index past the
   universe panics at 0x54b58d8. When there is no such row, the group is
   skipped. The book of that spot must exist (0x54b58c9 panics).
3. With (bid, ask) from 0x50eb1a0: `mid = (bid & ask) + ((bid ^ ask) >> 1)`.
   A zero bid, ask or mid skips the group (`jne` at 0x54ad32f).
4. The price: `round(mid as f64 * 0.5)` (0.5 at 0x459490, round 0x63efe40).
   Infinity gives 0, and values from 2^64 are clamped to u64::MAX. The price
   is at least 1. Then the tick `d = 0x5a01310(meta, pair, px)` is applied:
   `px = (px / d + 1) * d`, saturating (`jo` at 0x54ad425 -> u64::MAX), at
   least 1. This is `node115_assets::meta::native_ticks::spot_relative(meta,
   pair, advance = true, mid, 0.5)`. Examples: mid 101,000,000 -> 50,501,000;
   mid 5 -> 4; mid 1 -> 2.
5. The size is the sum in whole size units: `sum / 10^(wei - sz)` from
   0x434f580, which also returns the remainder.
6. `px * size` that wraps skips the group (`jo` at 0x54ad452). On chain byte 3
   only, a value above 10^12 (token 1) or 3 * 10^11 (any other token) skips
   the group (`ja` at 0x54ad486). A value equal to the cap passes.
7. Size 0: the zero-lot path calls 0x3bf61d0(spot, token, books) with the
   price in rbx. Otherwise 0x3bf61d0 is called twice and 0x3bfc7e0(spot,
   token, &group, rate). Then `0x54c9200(out, exchange, pair, px, size, &0u8,
   7)` is called.

## Results

75 cases: 54 orders, 5 zero-lot paths, 13 skips, 3 panics. Vectors sha256
in `verify.log`. Rust: `exchange::spot_dust::dust_conversion` (in
`src/exchange/src/spot_dust.rs`) uses the existing `spot_relative` of
node115-assets for the price. The test
`src/exchange/tests/begin_block_spot_dust_order_115.rs` walks each case's
groups in token order to the first group that is not skipped and compares
all 75 lines. Mutations run by hand: `advance = false` fails on
`zero-lots`, and applying the cap on every chain fails on `mid-max`.

Controls in `verify.py` (branch inverted in the target bytes, line compared):

| Jcc | Case | Result |
|---|---|---|
| `jne` sum not Some `0x54ad254` | `one-lot` | differs (skip) |
| `jne` zero side or mid `0x54ad32f` | `no-bid` | differs (zero lots) |
| `jo` value wraps `0x54ad452` | `value-wraps` | differs (order) |
| `jne` chain byte 3 `0x54ad463` | `c3-t2-3e11-above` | differs (order) |
| `jne` chain byte 3 `0x54ad463` | `c3-t2-3e11-at` | same |
| `ja` above the cap `0x54ad486` | `c3-t1-1e12-above` | differs (order) |
| `ja` above the cap `0x54ad486` | `c3-t1-1e12-at` | differs (skip) |
| `je` zero lots `0x54ad48f` | `zero-lots` | differs (order of size 0) |
| `je` zero lots `0x54ad48f` | `no-groups` | same |

No byte window, identity or gate change is claimed.

## Next question

What the order 0x54c9200 returns on an empty and on a crossing book, and how
the loop at `0x54ad7b8..0x54ae021` distributes the proceeds to the group's
users (0x3bfc7e0, 0x3bfc100, 0x51dcbd0, 0x4ef4a80, 0x582c1a0). This overlaps
the orderbook lane (#3915) for the order itself.
