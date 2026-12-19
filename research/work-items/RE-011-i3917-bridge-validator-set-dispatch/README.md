# RE-011 #3917: validator-set actions through the node, with the cold address #115 records

- Component ID: `bridge` (issue #3917, "Behavior and integration": action
  arms 30 `SignValidatorSetUpdate` and 46 `VoteEthFinalizedValidatorSetUpdate`
  dispatched through `src/hl-node`, and the joint sequence that ends in an
  epoch change)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main at the time of landing (see PR)
- Claim status: observation (instruction sequences, offsets, slots,
  extents and the field names `delegations`, `hot_user`, `cold_user` that
  #115's own ValidatorState writer uses for the three offsets); behavior
  test of the reconstruction (Rust).
- Scope included: where the recorded set of an epoch comes from
  (`0x36c7b30`, its row layout and its stake sum `0x4351de0`); the order of
  the voter lookup, the recorded-set comparison and the epoch selection in
  `0x44d69f0` and `0x44d7f10`; the dispatch of both actions in the node.
- Scope excluded: byte identity of any of these bodies (the staking packet
  `RE-008-node115-staking-identity-batch-5` compares `0x36c7b30`); who writes
  the stakes and cold address of the snapshot (`0x2bdf8f0` and the staking
  actions); the begin-block round `0x3688f90`, which the node still does not
  open. No byte-window or progress-gate claim.

## Reproduce

```
python3 research/work-items/RE-011-i3917-bridge-validator-set-dispatch/verify.py
cd src/hl-node && CARGO_TARGET_DIR=../../work/target-hl \
  cargo test --offline --locked --lib -- validator_set_votes withdrawal_votes l1_validators ledgers
```

Python 3 with Capstone and pyelftools; Rust 1.95.0, offline, locked. Static
only: the node is not executed, no network, no private key, nothing signed.
`offline.log` holds the outputs and the Rust mutation runs.

## Evidence (observed in the pinned binary)

Extents are complete FDEs found through `.eh_frame_hdr`; slot targets are the
addends of `R_X86_64_RELATIVE` rows of `.rela.dyn`. `verify.py` checks 68
instructions in 6 FDEs and rejects a one-byte change of each (68/68).

`0x276c9d0..0x276cc24`, the MessagePack writer of `ValidatorState` (the
value of the 104-byte `validator_states` rows, packet
`RE-008-i3928-staking-validator-rmp`), names the three fields of the 0x48-byte
value: `"delegations"` (`0x5f62fd`, length 11, `0x276ca46`), `"hot_user"`
(`0x459800`, length 8, `0x276cb4b`) written from `r14+0x20` (`0x276cb69`) and
`"cold_user"` (`0x5f7167`, length 9, `0x276cb91`) written from `r14+0x34`
(`0x276cbab`), both through the `"Address"` writer `0x2277b70`.

`0x36c7b30..0x36c7f6d` (`l1/src/staking.rs:239`), the rows of an epoch.
Without the epoch it stores `0x9b` (`0x36c7c0e`). For each validator value
(pointer in `rdx`) it copies `[rdx+0x20..0x34)` (`0x36c7d9d`, `0x36c7d93`)
and `[rdx+0x34..0x48)` (`0x36c7da6`, `0x36c7db2`), and calls `0x4351de0`
(`0x36c7ea9`) whose result goes to `[rsp+0xf8]` (`0x36c7eae`). The row is
`rbp = rsp+0xf8` (`0x36c7d1a`): the sum at +0, value+0x20 at +8
(`rbx = rsp+0x100`, `0x36c7ec5`, `0x36c7ebd`) and value+0x34 at +0x1c
(`0x36c7eda`, `0x36c7ecf`). It is inserted with `0x3901070` (`0x36c7ee4`).
`0x36ca5b0`, the address-to-key lookup used for the voter, compares the
signer with value+0x20, `hot_user` (packet `staking-snapshot-members-115`);
value+0x34 is `cold_user`.

`0x4351de0..0x4351f56`, the stake: over 0x20-byte rows it adds the u64 at
+0x18 and on carry takes `-1` (`0x4351e40`/`0x4351e47`/`0x4351e4b`, and the
other walk at `0x4351f22..0x4351f2c`). The sum saturates. The quorum's stake
rows `0x3dd9480..0x3dd99d3` call the same body (`0x3dd95e1`).

`0x44d69f0..0x44d7210` (arm 30): `rcx = [r9+0x58]`, the selected epoch
(`0x44d6a12`), then the voter lookup through slot `0x64e6478` -> `0x36ca5b0`
(`0x44d6a21`, hit word `0x1a2` at `0x44d6a46`); recovery through the slot of
`0x1536a90` (`0x44d6dab`), `0x12e` at `0x44d6e8d`; then `0x36c7b30` through
slot `0x64e8fa8` with the proposed epoch in `rdx` (`0x44d6ea7`/`0x44d6eaa`),
set equality `0x392b930` (`0x44d6eee`), epoch equality (`0x44d6f0a`) and
`0x37` (`0x44d6f10`).

`0x44d7f10..0x44d83e2` (arm 46): `r15 = r8` the history (`0x44d7f21`),
`r12 = [r8+0x58]` (`0x44d7f2d`), voter lookup (`0x44d7f3f`), the range check
`0x364cc80` through its slot (`0x44d7fbb`), `0x36c7b30` with the proposed
epoch `r13` (`0x44d7ff2`..`0x44d8005`), `0x37` (`0x44d8067`); `cmp r13, r12`
/ `jbe` to the end (`0x44d807c`, `0x44d807f`): no change for an epoch at or
below the selected one; the tracker `0x3f0e920` (`0x44d80c1`); when it
returns 1 (`0x44d80c6`), `mov [r15+0x58], r13` (`0x44d80da`) selects the
proposed epoch, and `0x368a570` (`0x44d8105`) prunes the older signature
rounds.

## Implementation and comparison

Before this packet `src/hl-node` kept one `u64` beside each signer of a
snapshot and gave the bridge the signer as cold address
(`L1Validators::electorate`), so every recorded set it could build had
hot = cold and could not equal a proposed set with real cold addresses; and
no node path called `sign_validator_set_update` or
`vote_validator_set_finalized`.

- `src/hl-node/src/l1_validators.rs`: a snapshot member now carries
  `Profile { cold, stakes }` (value +0x34 and +0x00); `Profile::power` is the
  saturating sum of `0x4351de0`; `electorate` and the new `recorded(epoch)`
  (`0x36c7b30`: `None` for `0x9b`, an error where #115 panics on a repeated
  row) use them. The node's own ledger encoding of the snapshot rows changes
  accordingly.
- `src/hl-node/src/validator_set_votes.rs`: decodes arms 30 and 46 (the
  action's profiles go into a set of (stake, first, second) rows) and runs
  them against the bridge with the selected epoch's set and the recorded rows
  of the proposed epoch. The panic of `0x36c7b30` is raised only where #115
  reaches it, after the range check and the recovery. A finalized vote that
  completes the quorum sets the selected epoch (`0x44d80da`).
- `src/hl-node/src/block_actions.rs`: `SignValidatorSetUpdateAction` (needs a
  bridge contract address) and `VoteEthFinalizedValidatorSetUpdateAction`
  are dispatched when the node has the validator store.

Tests (`validator_set_votes::tests`) use the real secp256k1 path and the
signature vectors of `RE-011-i3917-bridge-real-recovery` (independent Keccak,
ABI, EIP-712 and curve code), on Testnet and Mainnet:

- the recorded rows of epoch 64 equal the signed set only with the cold
  addresses of the snapshot; a stake split over two delegators sums; a sum
  past `u64::MAX` saturates; a repeated row is the panic;
- the order of refusals: `0x9b` (no selected snapshot), `0x2b`, `0x154`,
  `0x7e`, `0x12e`, `0x9b` (no rows for the proposed epoch), `0x37` (one cold
  address differs); a repeated row gives `0x7e` for a bad signature and the
  panic only for a good one; refusals leave the bridge unchanged;
- three signatures decide the round of epoch 64; a finalized vote for an
  epoch at or below the selected one changes nothing; the third finalized
  vote selects epoch 64, after which the old validators get `0x2b` and those
  of epoch 64 vote;
- both actions decode from their encoded form, out of order and with a
  repeated profile, to the set they name.

Rust mutation controls (`offline.log`): 8 source mutations, each killed by the
tests: cold address = signer (the previous model), wrapping or first-delegator
stake, no epoch selection, rows of the selected instead of the proposed
epoch, no panic, an eager panic before the recovery, and selection on a
signature quorum.

## Results and limitations

- The cold address of a validator-set update comes from value +0x34 of the
  snapshot row, and the power from the saturating sum of its stakes.
- Arms 30 and 46 run through the node, and the joint sequence sign ->
  finalize -> epoch selection is tested with real signature recovery.
- Not shown: what writes `delegations`, `hot_user` and `cold_user` into
  the active members in #115 (the node fills them only from its own ledger or from tests); the
  round `0x3688f90` that #115 opens after its first snapshot; byte identity.

Next question: which #115 code builds `cur_epoch_state` (the active
members) from the staking state, so the node can fill `hot_user`,
`cold_user` and `delegations` from actions instead of from its ledger.
