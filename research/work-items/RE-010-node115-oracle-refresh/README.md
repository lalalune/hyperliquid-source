# RE-010 node #115: when the borrow-lend step runs, and where its oracle prices come from

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the
target was executed: `tools/x86_115.py` interprets its instructions. Addresses are ELF
virtual addresses; offsets are within the exchange state.

## Question

The periodic step `0x2bdf8f0` trades for the backstop liquidator and liquidates accounts at prices
stored in the reserves. When does that part of it run, and what sets those prices? Earlier packets
(`RE-007-node115-bole-*`) read parts of the refresh `0x369a480` statically.

## Findings

1. **When.** `0x2be79b4..0x2be7ab5` divides the block time in Unix milliseconds, at least zero, by the
   interval at `+0x718`. If the quotient is larger than the word at `+0x720`, it is stored there and the
   step runs. So it runs at most once in each interval, and missed intervals are not made up for.
2. **Interest** of every reserve is accrued first, with `0x36a0200`. Token 0 gets no price.
3. **Three prices** are collected for each other token, all in USDC as raw spot prices:
   - the token's price in the map at `+0x318`;
   - the mark price of its perp on the first DEX;
   - the oracle price of that perp, or `+0x7a8` for the token at `+0x88`.
   Perp prices and `+0x7a8` are multiplied by `+0x7a0`, except those of perps named HYPE or PURR.
4. **Which perp** is fixed in the code for each chain:

   | Chain | Token: perp | Only a spot price is expected |
   | --- | --- | --- |
   | 0 Local | 3: 0 | |
   | 1 Sandbox | | |
   | 2 Testnet | 1: 125, 1105: 135 | 1204, 1435, 1503, 1543, 1544 |
   | 3 Mainnet | 150: 159, 197: 0 | 268, 360 |

5. **The median** of the prices found is stored, with the mean of two rounded down. It is first raised to
   the reserve's lower bound and then lowered to its upper bound, so the upper one wins. Both comparisons
   are between doubles: near 2^60, a price slightly outside a bound stays.
6. **Nothing stops a bad price.** If prices are missing, or more than 1.01 apart (not checked on Testnet),
   the target writes that down in a map and drops the map at the end. The median of what is left is stored
   all the same, even if it is one price. Only a median of zero keeps the old price.

`exchange::oracle_refresh` has this as `StepClock::due` and `refresh_reserves`, which returns the findings.

## Method

`verify.py` runs `0x369a480` from entry to return with everything below it in place, except the
insertion into the map of findings (`0x3ce2d10`) and the growth of two vectors. Each case runs with the
maps as trees and as rings, and the results must agree. Nothing in the state but the reserves may change,
and nothing may leak. The stretch `0x2be79b4..0x2be7ab5` runs on its own.

`src/exchange/tests/data/oracle_refresh.tsv` has 1,711 rows, 85 of which panic, and `borrow_lend_due.tsv`
has 788. The Rust code matches every row in debug and release builds.

## Negative controls

46 single-byte changes to the target's code each change a row or stop the run. 28 wrong versions of
the Rust source fail the replay tests.

## Limits

- The names `usdt_usdc_px` (`+0x7a0`) and `native_px` (`+0x7a8`) are inferred. `0x2767d10` sets one or the
  other by a flag, and the action with the fields `usdtUsdcPx` and `nativePx` has the same two choices. That
  the flag maps to them in this order was not traced.
- The names of the tokens are not in this code, so the table gives only indices.
- The map of findings itself is not covered. It is local and only dropped.
- In `verification.json`, the instructions of `0x369a480` that no row reached drop that map when it is not
  empty, unwind, or sort more than 20 prices. At most three are ever collected.
- The calls between this and the liquidations (the margin of the liquidator before and after, and its
  trading) are in other packets and are not joined here.
- No machine code was matched, so no gate, byte count or progress figure changes.

## Replay

    python3 research/work-items/RE-010-node115-oracle-refresh/verify.py
    python3 -m unittest tests.test_node115_oracle_refresh
