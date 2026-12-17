# RE-011: votes and signatures on withdrawals in node #115

- Component: `bridge`. Issues: #3929, #3917.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for the code paths and the interpreted steps; names are inferred. No gate changes.

## Question

After `withdraw3` a withdrawal is open. Does `Bridge2State` then do what #115 does with the signatures of validators,
their votes that Ethereum finalized it, and the removal of old rows?

## Result

Pruning (`0x44d7860`) did. The other two steps did not:

| Rule | #115 | Model before |
| --- | --- | --- |
| What a finalization vote is for (`0x44d7b10`) | The withdrawal and an Ethereum transaction hash. Each hash has its own voters | The withdrawal only, so votes for different transactions were added up |
| Destination and amount of the vote | Must be those of the open withdrawal, else `0x94` | Not in the vote |
| Amount from `0x0ccccccccccccccc` in the vote | `0x154`, before the validator is looked up | Not checked |
| Open votes of one validator | A new one is dropped without an error above 2,199 (`0x368cc5c`) | No limit |
| Signatures (`0x44d7210`) with a quorum | The signature that completes it marks the withdrawal as signed (`0x368b49d`). Later ones are still stored | No mark, and each later signature reported the quorum again |
| Two validators with one signer | The last one votes (`0x36ca5b0`) | The first one |

As for deposits, only the vote that completes a quorum decides. If stakes move so that the votes already cast are
enough, the withdrawal stays open or unsigned. A withdrawal does not have to be signed to be finalized.

[machine.rs](../../../src/bridge/src/machine.rs) now follows the target. `action-dispatch` already had most of these
rules in `withdrawal_signing.rs`; `hl-node` uses the state in `machine.rs`.

## In `hl-node`

`ValidatorSignWithdrawalAction` and `VoteEthFinalizedWithdrawalAction` now run in signed blocks
([withdrawal_votes.rs](../../../src/hl-node/src/withdrawal_votes.rs)). A block with one is still refused without L1
validators, without a DEX, or on a chain without a known contract address. The checkpoint stores the mark and the hashes.
One written before this change cannot be read if it has an open withdrawal.

## Evidence

Change types: non-ui

Proof of change: [verify.py](verify.py) interprets the target bytes with `tools/x86_115.py`; the node is not run. It
sends 1,184 steps in 73 scenarios, 30 of them pseudo-random, through `0x44d83f0`, `0x44d7210`, `0x44d7b10` and
`0x44d7860`. After each step it reads the state back from the maps that the native code built, into
[oracle.tsv](oracle.tsv). `src/bridge/tests/withdrawal_votes_emulated.rs` replays every row on the Rust model.

- Seven patches of the target code each change the table. With the vote limit patched from 2,199 to 3, the fifth open
  vote of a validator is dropped.
- [mutants.py](mutants.py) breaks the Rust code in 21 places, and a test fails for each. It first checks that the tests
  pass without a change.
- The signers that `hl-node` recovers for testnet and mainnet equal the
  [independent vectors](../RE-010-node115-withdrawal-signatures/vectors.py).

Runtime logs: [offline.log](offline.log).

```sh
python3 research/work-items/RE-011-node115-bridge-withdrawal-votes/verify.py
python3 research/work-items/RE-011-node115-bridge-withdrawal-votes/mutants.py
python3 -m unittest tests.test_bridge_withdrawal_votes_115
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```

## Limits

- The hash of the signed request, the Agent digest and the recovery are stubs in verify.py. It checks their arguments.
  [RE-010-node115-withdrawal-signatures](../RE-010-node115-withdrawal-signatures/README.md) covers them.
- No block test has an accepted contract signature. The signature of the action would have to recover to the same
  address, which needs a private key. A test below the block level has accepted ones.
- #115 stores a validator's 32-byte key. The model stores the signer that the key was looked up by, so votes are lost to
  a validator that changes its signer.
- Who calls `0x44d7860`, and with which time, is not known. Blocks do not prune.
- The handler `0x2c02dd0` also builds a ledger event after a decision. Its sink discards it in this copy.
- The maps stay below 65 rows, where they are flat. The tree forms were not run.

## Next

The signatures and votes on a validator set (`0x44d69f0`, `0x44d7f10`) are the last steps of `machine.rs` without a
replay.
