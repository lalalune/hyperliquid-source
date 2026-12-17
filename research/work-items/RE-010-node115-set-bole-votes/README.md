# RE-010 · the borrow-lend settings a global vote can change in #115

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: exchange (borrow-lend). Refs [#3929](https://github.com/lalalune/hyperliquid-source/issues/3929).
Addresses are ELF virtual addresses; offsets are within the exchange state.

**Question:** besides reserves, which settings does the `SetBole` vote change, and what
does it refuse?

[RE-010-node115-reserve-vote-text](../RE-010-node115-reserve-vote-text/) covers the
`Reserve` variant. This packet covers 13 of the other 17.

## Observations

[verify.py](verify.py) interprets `0x28cd7a0`, `0x538cd30` and `0x5397b50` from entry to
return. The first word of the vote selects the variant through the table at `0x5fc20c` in
the first handler.

| Word | Writes | Meaning, from the code that reads it |
| --- | --- | --- |
| 2 | byte `+0x7bc` | borrow-lend enabled |
| 5 | map at `+0x680` | `BackstopLiquidatorTokenParams`, below |
| 6 | byte `+0x7ba` | borrowing blocked |
| 7 | byte `+0x7bb` | supply liquidity required |
| 8 | byte `+0x6f0` | open |
| 9 | word `+0x6e8` | open; a fraction from 0 to 1, given as text |
| 11 | byte `+0x7b8` | accounts of class 4 may act |
| 12 | byte `+0x7b9` | accounts of class 3 or above 4 may act |
| 13, 14, 15, 17 | words `+0x790`, `+0x798`, `+0x788`, `+0x7b0` | open |
| 16 | words `+0x730..+0x768` | `RateLimit`, below |

Every integer must be below `u64::MAX / 20`. Otherwise the error is `0x154` with the value.

**`RateLimit`** has seven optional fields: the maximum and the period of the user and
global borrow-lend windows, both maxima of the account windows, and the second period of
the account windows. Each field is stored before the next is checked. A refused vote can
therefore leave earlier fields changed.

**`BackstopLiquidatorTokenParams`** holds a cap and two price bounds for a token:

1. The token must be in the token table (`0xfa`) and have a reserve (`0xf1`, subtype 0).
2. The lower and then the upper bound are converted from text by `0x46c8670`.
3. A cap of zero removes the cap.
4. `0x3694bb0` refuses an upper bound below the lower one, unless it is zero. The row is
   then unchanged, but a token seen for the first time keeps an empty row.

## Results

- 159 votes (78 accepted, 81 refused) give the same result and writes in all three
  handlers, with the reserves in a tree and in a ring. The whole state up to `+0x7c0` is
  compared, so a write anywhere else there would stop the run.
- 375 calls of `0x3694bb0` on an absent row and on four stored rows.
- `exchange::set_bole` matches every row in debug and release builds. It sets the
  `Settings` and `Limits` types that `action-dispatch` already reads.

## Negative controls

Ten one-byte changes to the target each change rows or stop the run. Four of them stop it:
three patch only the first handler, and one changes only the ring lookup, so the runs of a
vote disagree. Eleven wrong Rust sources compile and fail.

## Reproduction

```sh
python3 research/work-items/RE-010-node115-set-bole-votes/verify.py
python3 -m unittest -v tests/test_node115_set_bole_votes.py
```

Python 3.12.3 and Cargo 1.95.0; [offline.log](offline.log) has the output.

## Limits

- Hooks are those of the reserve vote packet. In `0x3694bb0` the hash, the lookup and the
  insertion of the map are hooks too.
- Only the names `BackstopLiquidatorTokenParams` and `RateLimit` come from the target's
  strings; they are matched to words 5 and 16 by their field counts (4 and 7). The
  meanings in the table come from earlier packets on the readers.
- No variant here writes `+0x7bd` or `+0x728`, which the same readers use.
- Not covered: words 4, 10, 18 and 19.
- Machine code is not compared. No captured binary was executed, and no gate or byte
  count changes.

Next: words 18 and 19, which call `0x64e6bc0` and `0x2761c40`. `Adl` and `ResetIndex` are
the names left with two fields, besides `TestnetAction`.
