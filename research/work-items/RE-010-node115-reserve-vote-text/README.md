# RE-010 · how #115 turns a reserve vote's text into stored integers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: exchange (borrow-lend). Refs [#3929](https://github.com/lalalune/hyperliquid-source/issues/3929).
Addresses are ELF virtual addresses with half-open ranges.

**Question:** a global vote sets a borrow-lend reserve with numbers written as text. What
integers does #115 store, and which error does each bad input give?

The [previous packet](../RE-010-node115-bole-reserve-upsert/) covered the operation that
stores the result. It left the text conversions and the decoding of the vote open.

## Observations

[verify.py](verify.py) interprets the authenticated bytes with `tools/x86_115.py`. The
handlers `0x28cd7a0`, `0x538cd30` and `0x5397b50` run from entry to return.

**The vote.** Each handler takes (result, vote, state). This is the vote's layout:

| Offset | Field |
| --- | --- |
| `+0x00`, `+0x10`, `+0x20`, `+0x30` | borrow, supply, user borrow and user supply cap: tag, value |
| `+0x40` | LTV, an optional string |
| `+0x58` | rate curve, four strings: base, maximum and kink rate, optimal utilization |
| `+0xb8`, `+0xd0` | lower and upper price bound, optional strings |
| `+0xe8` | token |

**Order.** The first failing step decides the error:

| Step | Error |
| --- | --- |
| 1. Token is in the token table | `0xfa` with the token |
| 2. LTV (`0x4215700`) | see below |
| 3. Rate curve (`0x4493270`), string by string, then its shape | see below |
| 4. Caps are below `u64::MAX / 20` | `0x154` |
| 5. Lower bound, then upper bound (`0x46c7f50`) | see below |
| 6. Price lookup (`0x3c48800`), then the operation | `0xf1`, subtype `0x0c` |

**Numbers.** Every string may have at most 100 bytes (`0x158`). `0x43099f0` parses it as an
exact decimal, then as a binary64 (`0xb0` if both fail).

**LTV and rates** are multiplied by 10^14 and must then be nonnegative integers
(`0x42151f0`). An LTV is 0, which removes it, or from 0.2 to 1. Rates may exceed 1, but
base ≤ kink ≤ maximum, and the optimal utilization is at most 1. Failures give `0xf1`,
subtype `0x0c`.

**Price bounds.** Zero clears the bound. This includes values that round to zero while
being parsed, such as `1e-30`.

- For token 0, any other number is stored as 1, even `-1`.
- Otherwise the first pair in the token's list that is quoted in token 0 supplies the
  scale: token 0's wei decimals minus the size decimals of the pair's base token. The
  product is rounded half to even. Zero, negative or too large gives `0xad`.
- With no such pair the tag is `0xfa` and its payload is never written.

`0x46c8670` is the same conversion without the token 0 rule. The handlers use it for
another vote, which ends in `0x3694bb0`.

**Price.** A token without a stored price gets the raw value of a price of 1.

## Results

- 325 votes (140 reach the operation, 185 refused) give the same result in all three
  handlers. Rows with at most four prices run twice: prices in a tree with an accepting
  operation, and in a ring with a refusing one.
- 632 bound texts, 400 of them from a fixed random seed, each through both conversions.
- `exchange::reserve_vote` matches every row in debug and release builds. It reuses the
  existing decimal, scaler and spot metadata code, and passes its patch to
  `upsert_reserve`.

## Negative controls

Fifteen one-byte changes to the target each change rows or stop the run. Two of them patch
only the first handler, and stop because the handlers then disagree. Thirteen wrong Rust
sources compile and fail.

## Reproduction

```sh
python3 research/work-items/RE-010-node115-reserve-vote-text/verify.py
python3 -m unittest -v tests/test_node115_reserve_vote_text.py
```

Python 3.12.3 and Cargo 1.95.0; [offline.log](offline.log) has the output.

## Limits

- Allocation, `memcpy`, error drop glue and the reserve operation are hooks. Error drops
  do nothing, so only the strings of the vote are checked to be freed.
- The shared interpreter has no 32-bit `mul`; `verify.py` adds it.
- [verification.json](verification.json) lists the instructions not reached: unwinding,
  and parts of the scaler that other callers use.
- Only this arm of the handlers is run. How the vote is deserialized, and when a vote
  reaches a handler, are outside this packet.
- Where inconsistent metadata makes the target panic, the Rust returns an error.
- "LTV" and the rate names come from the interest-engine packet and the strings cited in
  the previous one.
- Machine code is not compared. No captured binary was executed, and no gate or byte
  count changes.

Next: `0x3694bb0`, the operation behind the other vote, and the arm at `0x28d6325`, which
stores a fraction at state `+0x6e8`.
