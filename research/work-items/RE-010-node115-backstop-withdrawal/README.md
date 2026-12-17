# RE-010 node #115: how the backstop liquidator withdraws

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the
target was executed: `tools/x86_115.py` interprets its instructions. Addresses are ELF
virtual addresses; offsets are within the exchange state.

## Question

What does the withdrawal `0x2a890d0` take out of borrow-lend, and what does it change?
`RE-010-node115-backstop-trading` left it as a hook.

## Findings

`0x2a890d0` takes a token and an optional amount. An amount of zero succeeds at once.

**The largest amount** (`0x2bba100`), used when no amount is given:

1. It is what the user's shares are worth, rounded up, but at most the pool's cash.
2. If some shares would remain, worth less than 100,000,000 at the oracle price (the least
   amount, rounded up), the amount is lowered so that the least amount stays.
3. The account is valued first (`0x2bbc750`). The value decides nothing here, but if it
   cannot be computed, the withdrawal is refused.

**One attempt** (`0x2bb52a0`):

1. The amount becomes shares, rounded up. If that is all the user has or more, the amount
   becomes what the shares are worth, rounded down. If that is zero, nothing happens.
2. Shares and amount leave the totals of the pool. Status 5 if either is too small.
3. The word carried with the shares shrinks in proportion, rounded down.
4. The pool's equity may not fall (status 16), then interest accrues.
5. Cash plus realized fee must have fallen by exactly the amount (status 16).

A refused attempt is repeated with 0.99 and then 0.9 of the largest amount. An amount that
was given is tried once and must be met exactly (status 12). Other statuses are 3 for an
overflow, 6 for an index of zero, 7 for a value out of range and 9 for a missing reserve.

**The write-back** (`0x2a89500`) credits the spot balance, then stores the reserve and the
user's positions. A position without shares keeps its row. The price passed with the credit
is 0 for token 0, otherwise the entry at `+0x318` or a power of ten from the metadata.

**The account value** (`0x2bbc750`) sums debts, rounded up, and supplies, rounded down, in
token 0. Supplies with an LTV are summed four times: unweighted, then with the weights
`ltv`, `(1 + ltv) / 2` and `(2 + ltv) / 3`. Below an LTV of one half the last two are
`2 ltv / (1 + ltv)` and `3 ltv / (1 + 2 ltv)`. One token can be left out of the weighted sums.

`exchange::backstop_withdrawal` has these as `withdraw` and `account_value`.

## Method

`verify.py` runs `0x2a890d0` from entry to return with the calculation, interest, checks and
map code below it. Every case runs three times: with small trees, with rings, and with a user
tree of two levels. The results must agree. Nothing else in the state up to `+0x7c0` may
change, and the live allocations must be those the maps hold. Hooks stand in for the credit
`0x3bfa910`, the allocator, memory copies and the report of a saturated sum.

`0x2bbc750` is also run on its own, as a tree and as a ring.

`src/exchange/tests/data` has the rows: 940 in `backstop_withdrawals.tsv` and 502 in
`backstop_account_values.tsv`. The Rust code matches every row in debug and release builds.

## Negative controls

29 single-byte changes to the target's code each change a row or stop the run; the first
changed row is recorded. 28 wrong versions of the Rust source fail the replay tests.

## Limits

- `0x2bb52a0`, `0x2bba100` and `0x2a89500` also serve other operations and modes. The only
  calls to `0x2a890d0` pass operation 3, so only that was run. Supply, borrow and repay go
  through `0x2bb68e0`, which has further checks and is not covered.
- The credit `0x3bfa910` is left to the caller, and `withdraw` does not return its price.
  `action-dispatch` and `clearinghouse` already have both.
- After a panic the rows do not say what the state is.
- No sum of values saturated; that takes more than 640 tokens. The Rust code saturates.
- The test for falling equity never refused a withdrawal: only the failure to compute it did.
- `verification.json` lists every instruction that no row reached. Beside the above they are
  unwinding, padding, failed allocations and the freeing of trees on a refusal.
- No machine code was matched, so no gate, byte count or progress figure changes.

## Replay

    python3 research/work-items/RE-010-node115-backstop-withdrawal/verify.py
    python3 -m unittest tests.test_node115_backstop_withdrawal
