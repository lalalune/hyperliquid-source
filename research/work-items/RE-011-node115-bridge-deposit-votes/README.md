# RE-011: votes on bridge deposits in node #115

- Component: `bridge`. Issues: #3929, #3917.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for the code paths and the interpreted votes; names are inferred. No gate changes.

## Question

The December 11 review said the bridge code had no deposit vote. `Bridge2State::vote_eth_deposit` was added later,
but cited no #115 function. Does it do what #115 does?

## Result

It did not. The state step is `0x44d6400`, which no packet had described. The
[action inventory](../RE-010-node115-action-entry-inventory/README.md) led to it: `0x283cc50`
(`vote_eth_deposit`) and `0x285eb90` (`l1_validator_vote_bridge_deposit`) both call it, as do their copies for the
other two dispatch state types (`0x5869820`, `0x5869b50`, `0x58c32f0`, `0x58c2f60`).

| Rule | #115 | Model before |
| --- | --- | --- |
| Who votes | Validators of the active epoch, and members of the address set at Exchange `+0xdb8` | Validators |
| Decision (`0x3687710`) | More than two thirds of the stake, and more than the fraction at Bridge2 `+0x50` of the members (`0x41f7c40`). A fraction of zero turns the second rule off | Stake only |
| Deposit below 5 USDC | Finished but not credited (`0x44d692e`) | Credited |
| Balance overflow | Reported, then saturated (`0x44d69c8`) | Invented error, deposit refused |
| Amount from `0x0ccccccccccccccc` | Error `0x154` | Accepted |
| Event that is not a deposit | Error `0x39` | Accepted |
| Block 0 with nothing pruned | Error `0x2f` | Accepted |
| Vote on a finished deposit | Recorded if the same user and amount were reported before, else error `0x2e` | Always an error |
| Votes after the decision | Kept, with the decided report marked | Deleted |
| Open reports of one voter | A new one is dropped without an error above 2,199 (`0x368dc2c`) | No limit |

The checks run in this order: sender (`0x2b` or `0x2c`), amount, event type, pruned block, finished deposit.
`0x44d6680` then stores the finished deposit and adds the amount to `bal`.

Only the vote that completes both majorities decides. If the stake moves so that the votes already cast are enough,
later votes are recorded and the deposit stays open (scenario `stake_drops`).

[deposit_votes.rs](../../../src/bridge/src/deposit_votes.rs) and
[machine.rs](../../../src/bridge/src/machine.rs) now follow the target. The tracker `0x368d380` is the one already
reconstructed for withdrawals in `raw_signature_tracker.rs`, compiled for another key, value and second voter group.
The [digest tracker](../RE-010-node115-digest-tracker/README.md) uses the same address set and the same fraction rule.
`hl-node` stores the new fields in its checkpoint. The bridge section of a checkpoint written before this change
cannot be read if the bridge was used.

## Method and controls

[verify.py](verify.py) interprets the target bytes with `tools/x86_115.py`; the node is not run. It starts from an
empty state and sends 1,105 votes in 84 scenarios, 40 of them pseudo-random. The native code builds its own maps, and
the state is read back from them after each vote. Allocation, libc memory functions, the error log and the overflow
report are stubs.

- [oracle.tsv](oracle.tsv) has each vote with its result and the state after it.
  `src/bridge/tests/deposit_votes_emulated.rs` replays every row on the Rust model.
- Nine one-place patches of the target code each change the table. With the open-report limit patched from 2,199 to 3,
  the fifth open report of a voter is dropped.
- [mutants.py](mutants.py) breaks the Rust model in 15 places; the oracle test fails for each.

## Limits

- Where #115 sets the fraction at `+0x50` is not known. The model starts at zero, which turns the member rule off.
- #115 stores a validator's 32-byte key. The model stores the address that the key was looked up by.
- `0x44d6680` also appends the time and event to a ring at Bridge2 `+0x60`. Its reader is not known and the ring is
  not modelled. It may be what removes old votes.
- After a credited deposit the handlers call `0x2c00e90`, which credits the user's account. That step is not
  reconstructed here. See RE-011-node115-bridge-deposit-credit, which also runs both actions in `hl-node` blocks.
- The scenarios stay below 65 map entries, where the native maps are flat. The tree form was not run.

## Reproduce

```sh
python3 research/work-items/RE-011-node115-bridge-deposit-votes/verify.py
python3 -m unittest tests.test_bridge_deposit_votes_115
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
```

## Next

Done in RE-011-node115-bridge-deposit-credit.
