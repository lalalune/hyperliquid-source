# RE-007 (`#3916`): the whole auto-deleveraging call `0x446c200` of node #115

- Component ID: risk
- Target: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: given a clearinghouse, trade prices and the accounts to check, what does `0x446c200..0x4472001` (24,065 B,
  `l1/src/clearinghouse/clearinghouse.rs:1832..1903`) return, and what does it leave behind?
- Claim status: observations from interpreting the target's bytes, with an independent Rust model that agrees on every
  case. Names of types and fields are inferred, except where a string is quoted.
- Included: the call and the 115 other functions it runs in these cases. Excluded: the fee distributor `0x4479590`, whose
  calls are recorded and not run; the callers; byte identity; any network or live state. No progress gate is requested
  and no byte window is registered.

Earlier packets cover parts: the ranking formula `0x446b840` and its boundaries (`RE-007-node115-adl-multiuser-ranking-boundary`,
which lists multi-account runs as not run), candidate consumption (`RE-007-node115-i3916-a`), the rank scan and the slice
drop. None runs the function as a whole.

## Reproduce

From the repository root, with the pinned `artifacts/node/115/hl-node` present. The binary is read, never executed.

```sh
python3 research/work-items/RE-007-node115-i3916-adl-whole-call/verify.py             # about 1 min
python3 research/work-items/RE-007-node115-i3916-adl-whole-call/verify.py --controls  # with the branch controls, slow
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=work/target cargo test --offline --locked \
  --manifest-path src/clearinghouse/Cargo.toml --test adl_whole_call_115
```

`adl.py` extends the interpreter setup of `RE-007-node115-i3916-backstop-takeover` and runs from `0x446c200`. Replaced
besides what that packet lists: the distributor (recorded), string formatting `0x141e3a0` (an empty string; the messages
are not part of the result) and two rayon lookups, which report no pool, so parallel folds run in sequence.
`adl_cases.py` has 42 named and 300 seeded cases; `vectors.txt` has one line each, `name|input|result`.

## Observations

Arguments: `rdi` result, `rsi` clearinghouse, `edx` a mode byte that only decides whether messages are built, `rcx` a
context with the trade counter at `+0x38` and the time at `+0x60`, `r8` an oracle whose prices the trades use, `r9` the
accounts to check, and on the stack an argument for the distributor and a set of accounts to close at once.

Each round:

1. **Shortfalls.** For every account in `r9`, the cross account and each isolated position whose value at the
   clearinghouse's own marks is below 0. Zero is not below.
2. **Which count.** A shortfall counts if its asset only allows isolated margin, or if its account is in the set to close
   at once. The rest are added up. If the sum reaches the word at `+0x4b8`, `self.adl_shortfall_remaining` (string at
   `0x43f3ab`), all count; one unit less and only the first kind does ("Not performing auto-deleveraging because shortfall
   is acceptable", `0x7d2430`).
3. **Order.** Positions to close are grouped by asset, longs before shorts, and within a group by address. Surpluses
   (step 6) go by address, then cross before isolated by asset. The size of the shortfall has no influence on the order.
4. **Counterparties** (`0x3c6d620`, `0x446b840`). Holders of the other side are ranked once per round at the marks. The
   highest rank goes first; among equals the highest address. A holder is used up to its whole size before the next, and
   one whose size has meanwhile become zero is skipped. If none is left the node panics at `clearinghouse.rs:1832:56`.
5. **Trades** (`0x4472010`). Both legs run at the price from `r8` (row word `+0x20`) without a fee. For an isolated
   shortfall a positive value at the `r8` prices is taken out before the account's leg and put back after it.
6. **Surplus.** What a closed account still has above 0 is debited (`0x4204b80` for isolated, the cash word for cross) and
   passed to `0x4479590` with account argument 0.
7. Both sides of every trade join `r9`, so an account that a trade pushes below zero is closed in the next round. The
   call ends after the first round without trades, and that round is counted.

The result has the trades by (asset, side), the accounts closed by asset, and the number of rounds. A trade record is
0x288 bytes: both accounts with their sizes before the trade, a number, price, size, notional, the time and the isolated
asset. The counter stops at `u64::MAX`; trades then share a number.

Consequences that a replacement must keep:

- Price sources differ: who is below zero and how holders rank follows the clearinghouse's marks, what is paid follows
  `r8`. With an `r8` price better than the mark a closed account ends with a surplus, which it loses.
- With the byte at `+0x508` clear nothing is traded or returned as a trade, but `closed` is filled, the counter advances
  by the number of trades that would have been made, and a missing counterparty still panics.
- Cash plus isolated balances plus what the distributor receives, and net size per asset, are the same before and after
  every case that ends without panic and saturation.

## Implementation and comparison

`src/clearinghouse/src/auto_deleverage.rs` was written from the disassembly. For it, the leg `0x4472010` and the isolated
debit `0x42020f0` were split out of `apply_perp_trade` in `oracle_close.rs`; that function's own replay
(`oracle_close_emulation_115`) still passes. `src/clearinghouse/tests/adl_whole_call_115.rs` compares every field of every
trade, the closed sets, rounds, the distributor's amounts, recent open interest, the grown `r9` set, the counter, all
accounts, positions, order index, open interest, active and touched sets, the panic location, and whether anything
saturated: 342 of 342 equal, with 455 trades, 36 cases with a surplus and 38 panics.

A first version ordered shortfalls by asset and value. Three seeded cases contradicted it and led to the order in step 3;
the case `several surpluses` now pins the order of the distributor's calls.

Controls (`offline.log`):

- Target: every conditional branch of `0x446c200` that the cases reach is inverted in turn. 169 of 212 are
  noticed: 102 change a result, 67 stop the interpreter (a read outside the model, or more than four times the steps).
  43 change nothing: 13 lie in the self-checks described under Limits; the other 30 were read one by one and decide
  whether to release memory, whether to build a message, or between map and copy paths with the same outcome. The same
  procedure on unmodified bytes notices nothing.
- Model: 12 of 13 single edits of the Rust model make the replay fail (rank order and ties, the allowance boundary, both ways
  of counting at once, the value kept out of the isolated leg and its prices, surplus and its order, the grown `r9` set,
  the number of rounds, trade prices). The 13th, keeping a holder whose size is exactly used up, is equivalent: the
  holder is skipped at size zero.

## Limits

- 2,349 of the 4,404 instructions of `0x446c200` are reached. 907 of the others are the panic and unwind tail from
  `0x4470e4c`. Most of the rest are the B-tree forms of maps and sets, slice copies, the initialisation of lazy cells
  and formatting.
- After the trades the node checks its own work and only builds messages: "BUG … balance decreased" (`0x435c2a`) if a closed
  account is worth less than before (`0x446f204`), and "BUG … non-zero final szi" (`0x430b54`) if it still has the position
  (`0x446f434..0x446f8e0`). The cases reach the first and not the second. Where the messages go was not followed, and the
  Rust model has neither.
- The distributor is a recording stub. If it changes accounts, the node sees that before the next surplus and the
  next round, and these cases do not show it.
- Parallel execution is assumed to give the same ranking as the sequential fold.

The distributor has its own packets (`RE-004-route-amounts-115`, `RE-010-node115-exchange-perp-distribution`). Next step: run
`0x446c200` with it interpreted instead of recorded, and compare with this model joined to theirs.
