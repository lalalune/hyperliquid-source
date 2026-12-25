# `withdraw3` in node #115

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Components: `bridge`, `action-dispatch` (#3929,
#3917). Static only: the target bytes are read and interpreted, never executed. No gate is changed.

## Observed in the target

Handler `0x246cd10` calls `0x2c3bd50`, which prepares some account classes and then calls `0x2c3edb0` for all of them.
`0x2c3edb0` works in this order. Each refusal leaves the state as it was.

1. `0x158` if the destination or the amount has more than 100 bytes.
2. `0x79` if the time at `+0x60` is before the one at `+0x4294`, or the height at `+0x28` is below `+0x4228`. Its flag
   tells whether the height is at least `+0x10` plus 5,000.
3. `0x28` if the byte at `+0x37da` is 1 and the one at `+0xd84` is 0.
4. The time of the action times 1,000 is the nonce: `0xca` if it overflows, `0x5d` if it is not above the first word of
   the user row at `+0x968`. `usdSend` writes the same word.
5. The amount is read with six decimals, half to even, with the error of the parser or `0x31` for 0.
6. `0x28` if the amount plus the optional word at the start of Bridge2 is more than the bridge balance.
7. `0x29` above 10,000,000 USD.
8. `0xbb` for a bad destination, `0x3a` for the zero address and for the USDC contract on Arbitrum.
9. `0x4482830`: `0x5f` if the amount is not above `bridge2_withdraw_fee` (DEX `+0x4c0`), `0x34` if it is above the
   withdrawable amount (`0x446bdd0`).

Then the amount is debited, the fee is split, and the amount less the fee leaves the DEX total at `+0x4a8`.
`0x44d83f0` files that net amount under user and nonce and takes it off the bridge balance. The nonce goes into the user
row, the byte at `+0x3e` of the row is cleared, and the user totals get the negative gross amount.

`0x4482950` splits a fee over the validators of the active epoch at `+0x3f08`, in the order of their keys. Each one with
stake gets `trunc(stake / total * fee)` in binary64, credited to its signer even if it is 0. The rest goes to
`0x4479590`. Without the epoch or without stake that is all of the fee. The sum of the stakes saturates, and then the
shares can add up to more than the fee and the rest is negative. A `usdSend` to a new account pays its fee the same way.

## Correction

`Bridge2State::request_withdrawal` had checks that `0x44d83f0` does not have: the `0x154` limit, and a refusal of the
user and nonce of a finished withdrawal. `0x3689150` only looks at open withdrawals, with `0x9e` for a duplicate, and
`0x44d83f0` panics on it and on a balance that is too small. The nonce rule of `withdraw3` is what keeps a finished
withdrawal from coming back. The method and the three tests that asserted the old rules are changed.

## In `hl-node`

`withdraw3.rs` runs `withdraw::check` in signed blocks and makes the changes in the order above. The fee goes through
`Venue::share_fee`, as for `usdSend`. The word at `+0x4c0` is a new last section of `ledgers.bin`, left out if unset.

## Evidence

Change types: non-ui

Proof of change: [verify.py](verify.py) builds an exchange image for each of 228 scenarios and runs the target bytes of
`0x2c3edb0` with its parsers, the fee code and the bridge request. It writes [oracle.tsv](oracle.tsv), and
`src/action-dispatch/tests/withdraw_emulated.rs` replays every row on `src/action-dispatch/src/withdraw.rs`.

- 78 scenarios have two faults at once and fix the order of the checks.
- 11 patches of the target code each change a row.
- [mutants.py](mutants.py) breaks the Rust code in 23 places, and the test fails for each.

The blocks are tested in `src/hl-node/tests/activation_fee.rs`. 14 deliberate faults in the `hl-node` code each fail a
test there or in `withdraw3.rs`.

Runtime logs: [offline.log](offline.log).

```sh
python3 research/work-items/RE-011-node115-withdraw3/verify.py
python3 research/work-items/RE-011-node115-withdraw3/mutants.py
python3 -m unittest tests.test_withdraw3_115
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test withdraw_emulated
```

## Limits

- `hl-node` does not store the times and heights of step 2, the DEX total or the user totals. So it never gives `0x79`.
  It has the bytes of step 3 and the reserve of the bridge since RE-011-i3917-bridge-reserve-vote. Without the fee at `+0x4c0` it refuses the block, as it
  does if something is left for the fee routes and the state has no trades.
- The table lookups, `0x446bdd0`, the debit and credit of a balance, `0x4479590` and the user totals are stubs that
  record their arguments. Other packets cover them.
- The account preparation in `0x2c3bd50` before and after the call is not covered. It applies to class 4 without the flag
  at `+0x7b8`, and without the flag at `+0x7b9` to class 3 and in some states to class 2.
- The names of the bytes `+0x37da` and `+0xd84` and of the word at the start of Bridge2 come from their use here.
- A fee above `i64::MAX` panics in `0x4482950`. It cannot reach it from here, and no scenario shows it.
- Maps stay small enough to be flat. The tree forms were not run.

## Next

Done in [RE-011-node115-bridge-withdrawal-votes](../RE-011-node115-bridge-withdrawal-votes/README.md).
