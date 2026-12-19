# RE-011 #3917: deposits, withdrawals and an epoch change on one #115 Bridge2 state

- Component ID: `bridge` (issue #3917, "Behavior and integration": join the vote
  packets into one sequence test with an epoch change in between)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `9ec5f3d02e` (origin/main)
- Claim status: interpreted behavior (the target bytes run by `tools/x86_115.py`
  on one persistent native state per scenario); Rust behavior test of the model
- Scope included: the eight bridge entry points of the three vote packets, run
  in mixed order on the same Bridge2 image and the same validator history:
  `0x36ca5b0` + `0x44d6400` + `0x44d6680` (deposit vote, finished deposit and
  credit), `0x44d83f0` (open a withdrawal), `0x44d7210` (sign it), `0x44d7b10`
  (finalize it), `0x3688f90` (the round a publishing begin block opens, see
  `RE-011-i3917-bridge-begin-block-round`), `0x44d69f0` (sign a validator set),
  `0x44d7f10` (finalize a set; its quorum writes the selected epoch at history
  `+0x58`, `0x44d80da`) and `0x44d7860` (prune).
- Scope excluded: the stubs these packets already document (allocation, libc
  memory functions, error log, the request hash `0x4526e40`, the Agent digest
  `0x46e1cb0`, the ECDSA recovery `0x1536a90`; real recovery is
  `RE-011-i3917-bridge-real-recovery`), member deposit votes (the member set is
  empty here), the event ring at Bridge2 `+0x60` (not modelled in Rust), the
  exchange-side ledgers (user balances, withdraw3 fees), and anything above the
  bridge such as the action handlers. No byte-window or gate claim.

## Reproduce

```
python3 research/work-items/RE-011-i3917-bridge-joint-sequence/verify.py
cd src/bridge && CARGO_TARGET_DIR=../../work/target-bridge \
  cargo +1.95.0 test --offline --locked --test joint_sequence_emulated
```

Python 3, standard library and the repo's `tools/x86_115.py`; Rust 1.95.0,
offline, locked. Static only: the node is not executed, no network, no key,
nothing signed. `--write` regenerates `oracle.tsv`; without it the run fails
on drift. `offline.log` holds the outputs and the mutation runs.

## Evidence

`verify.py` reuses the `Bridge` images of `RE-011-node115-bridge-deposit-votes`,
`RE-011-node115-bridge-withdrawal-votes` and
`RE-011-node115-bridge-validator-set-votes` (one subclass chain, so one memory
image), adds a request-hash stub that dispatches on the request tag (5 from
`0x44d7210`, 4 from `0x44d69f0`; any other tag fails), and records after every
step the balance (`+0x1c8`), deposit votes (`+0x30`), finished deposits
(`+0x160`), pending withdrawals and their signatures (`+0x98`), withdrawal
finalization votes (`+0xd0`), finished withdrawals (`+0x1a0`), the pruned
block (`+0x1d0`), the selected epoch (history `+0x58`), validator-set signature
rounds (`+0x108`) and finalization votes (`+0x140`). A refused step must leave
all of it unchanged.

Table (`oracle.tsv`): 27 scenarios, 1,768 steps (deposit 454, open 49, wsign
224, wfinal 320, round 80, vsign 157, vfinal 410, prune 74); 27 steps move the
selected epoch. Three scenarios are written out:

- `deposit_withdraw_across_an_epoch_change`: a deposit is credited by epoch 7
  (signer 4 refused `0x2b`); a withdrawal gets two signatures; round 8 opens,
  the set of epoch 8 is signed and finalized, which selects it; signer 3 is
  then refused (`0x2b`), signer 4 signs with key 3 and, with the epoch 8 stakes
  of keys 1 and 2 (50 and 150), completes the signature quorum; the withdrawal
  is finalized (`decided:112`); a second deposit is decided by the epoch 8 set;
  round 8 again is `0x9e`; prune removes both finished deposits and the
  withdrawal, a deposit at or below the pruned block is `0x2f`, and a late
  finalization vote is `0x94`.
- `open_votes_meet_new_stakes`: votes cast under epoch 7 stay keyed by
  position and are counted with the stakes of the epoch selected later: the
  deposit voted by keys 1 and 2 under epoch 7 is decided by signer 4 (key 3)
  under epoch 8, and epoch 9 is selected by keys 2 and 3 with the epoch 8
  stakes (250 of 300); after that signers 2 and 4 are refused (`0x2b`).
- `change_while_signing_a_set`: two epoch changes (7 -> 8 -> 9) while the
  round of epoch 9 collects signatures: keys 1 and 2 sign under epoch 7, key 3
  (signer 4) under epoch 8 decides it; signer 3, no longer in the set, gets
  `0x2b/0` (refused before recovery). Under epoch 9 only signers 5, 6 and 7
  sign, finalize and vote.

The other 24 are generated (fixed LCG seed `0x3917`, 48 draws each) over a
history of epochs 7 to 10.

Mutation controls on the target bytes, each changes the table of its scenario
(5/5): the epoch selection store `0x44d80da` removed, the withdrawal signer
check `0x44d7480` skipped, the deposit signer miss word `0x36ca928` changed,
the quorum tie `0x422e25f` (`setb` to `setbe`), and the prune time compare
`0x44d79f8` (`ja` to `jae`).

## Implementation and comparison

`src/bridge/tests/joint_sequence_emulated.rs` replays every row on one
`Bridge2State` per scenario, taking for each step the
`ValidatorSetSnapshot` of the epoch selected at that point (and selecting the
epoch on a `vote_validator_set_finalized` quorum, as the hl-node caller does),
and compares the step result and all ten state columns. Result: 1,768 of 1,768
rows equal, 27 of 27 epoch changes.

Rust mutation controls (`offline.log`): replaying with the starting epoch's set
instead of the selected one fails (`ok` against `0x2b`); an
`open_signature_round` that accepts an open round fails (`ok` against `0x9e`).

## Results and limitations

- Established: on one state, the model follows the interpreted target through
  deposit credit, withdrawal request, signatures, finalization, pruning and
  validator-set changes, including votes that straddle an epoch change.
- Limits: the stubs listed above; generated scenarios decide few deposits
  (5 credited, 8 decided below the credit minimum) and 12 withdrawals; the
  history maps stay small enough for the ring reader, so the tree arms of the
  `L1Map`s are not reached; member votes and the hl-node ledgers outside the
  bridge are not part of the table.
- No progress gate requested. Next question: drive the same sequence through
  `src/hl-node` actions (signed `VoteEthDeposit`, `withdraw3`,
  `ValidatorSignWithdrawal`, `SignValidatorSetUpdate`,
  `VoteValidatorSetFinalized`) across a publishing begin block.
