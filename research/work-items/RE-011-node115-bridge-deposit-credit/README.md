# Bridge deposits credit their users in node #115, and in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Components: `bridge`, `abci` (#3929, #3917). Static
only: the target bytes are read and interpreted, never executed. No gate is changed.

[`RE-011-node115-bridge-deposit-votes`](../RE-011-node115-bridge-deposit-votes/README.md) has the vote and the quorum.
This packet adds what follows a decided deposit, and runs both vote actions in blocks.

## Observed in the target

`0x283cc50` (`VoteEthDepositAction`), `0x285eb90` (`l1ValidatorVoteBridgeDeposit`) and `0x2beee5b` call `0x2c00e90`:

1. It finishes the deposit with `0x44d6680` and stops if the bridge does not credit it, which is below 5 USD.
2. If the user has no row in the table at `+0x60` of any DEX and none in the spot table, the byte at `+0x3e` of the user
   row is set and `0x2c01570` pays what waits for the account.
3. The perpetual balance in DEX 0 and the DEX total at `+0x4a8` grow by the deposit. The total saturates.
4. It writes an event and adds the amount to the user totals.

The byte at `+0x3e` takes away the free cases of `0x2bfad60`: the first send of the account has the 1 USD fee, also to an
account that exists ([usdSend](../RE-010-i3929-usd-send/README.md)).

The validators that vote are those of the selected epoch at `+0x3f08`. `0x2bdf8f0` publishes a snapshot of them as the
first step of the begin-block work, behind the bucket guard at `+0x4198`, unless the round at `+0x28` is 0.

## In `hl-node`

`l1_validators.rs` holds the validator store of
[`RE-017-node115-validator-snapshot-publication`](../RE-017-node115-validator-snapshot-publication/README.md), the member
set at `+0xdb8` and the marked users. They are a new last section of `ledgers.bin`, left out when empty. Blocks publish
the snapshots and run both votes. `usdSend` and `spotSend` read the mark.

## Evidence

Change types: non-ui

Proof of change: [verify.py](verify.py) runs the target bytes of `0x2c00e90` in 59 cases: every mix of rows in two DEXes
and the spot table, with and without credit, and the ends of the amount and the total. Four patches of the target code
each change the result. Ten anchors bind the publication and its guard.

`src/hl-node/tests/deposit_votes.rs` sends signed votes through blocks: quorum, restart between votes, late votes,
deposits below 5 USD, members, the fee mark, later snapshots and the tags. [mutants.py](mutants.py) breaks the `hl-node`
code in 13 places, and a test fails for each.

Runtime logs: [offline.log](offline.log).

```sh
python3 research/work-items/RE-011-node115-bridge-deposit-credit/verify.py
python3 research/work-items/RE-011-node115-bridge-deposit-credit/mutants.py
python3 -m unittest tests.test_bridge_deposit_credit_115
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```

## Limits

- Nothing in `hl-node` fills the validator store but its API: the actions that register validators there and force an
  epoch are not run in blocks. Without a store, or without a market, a block with a vote is refused.
- The DEX total, the user totals, the event and the table at `+0x5d0` that `0x2c01570` pays from are not stored.
- A `spotSend` that owes the fee still refuses the whole block. A `usdSend` pays it.
- After its first snapshot #115 prepares a signature round of the bridge (`0x3688f90`). That is not done.
- Votes are stored by signer and not by the 32-byte key of the validator. This differs if a validator changes its
  signer while a deposit is open.
- The user searches ran on tables with one row, where the target compares without a hash.

## Next

`withdraw3` runs in blocks too, see [its packet](../RE-011-node115-withdraw3/README.md). So do the votes and
signatures of validators on a withdrawal, see [theirs](../RE-011-node115-bridge-withdrawal-votes/README.md).
