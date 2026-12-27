# RE-009 #3923: a decided SetHardPolicy `v`, from the handler to the state that the votes change

- Component ID: `abci` (task RE-009, issue #3923). The Rust is in `src/hl-node`.
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Question: `VoteGlobalAction::SetHardPolicy` (word 113, `XX`) was known in three separate parts. What does one decided
  vote leave in the exchange state, and does a block of hl-node leave the same?
- Claim status: the rows of [oracle.tsv](oracle.tsv) are observations from interpreting the bytes. The node was not run.
  Field names are inferences of the packets named below.
- In scope: the arm for word 113 in `0x538cd30`, `0x5397b50` and `0x28cd7a0`, the text parser `0x421e4e0`, the setters
  `0x54cf1b0`, `0x54cf3c0` and `0x2bf2a60`, their dispatchers and collections, and the apply step `0x50d3f40`,
  `0x50d3530` and `0x2913750` for the votes D, Q, C and P, all interpreted in one run.
- Out of scope: votes G, E and O in this path; how the global vote is counted before the handler
  ([RE-010-node115-exchange-global-vote](../RE-010-node115-exchange-global-vote/README.md)); byte identity.

## Reproduce

Python 3.12 with the standard library, from the repository root (about 2 minutes, or 15 s with `--no-mutants`):

```sh
python3 -B research/work-items/RE-009-i3923-hard-policy-recheck-apply-115/verify.py
(cd research/work-items/RE-009-i3923-hard-policy-recheck-apply-115 && sha256sum -c MANIFEST.sha256)
(cd src/hl-node && cargo test --offline --lib -- hard_policy member_fraction)
```

`verify.py` builds on the merged harnesses of [RE-009-i3923-l1-vote-recheck-115](../RE-009-i3923-l1-vote-recheck-115/README.md),
[RE-010-node115-l1-vote-apply](../RE-010-node115-l1-vote-apply/README.md) and
[RE-010-node115-reserve-vote-text](../RE-010-node115-reserve-vote-text/README.md) and pins each by digest.
[offline.log](offline.log) is its output.

## Evidence

34 scenarios with 110 tracked votes run in each of the three layouts, with identical rows and no difference from the model
in `verify.py`. 73 votes are decided, and the apply step refuses 6 of them.

- The votes act in the order of their keys. Three votes for the deployer of one name leave the last one (`name_twice`),
  and a user that is taken off and put on the list ends on it (`user_off_then_on`).
- A refusal of the apply step (`0x68`, `0x156`) is dropped. The votes after it still act, and the handler answers
  `0x1a2` (`refusals_between`, `all_refused`).
- A text that does not parse (`0xb0`) or is longer than 100 bytes (`0x158`) leaves the old fraction and every vote.
- A disabled tracker stores the new fraction and decides nothing.

Controls: a model that applies the votes in reverse is refuted by 4 scenarios, and one that stops at the first refusal by
one. Of the 117 conditional jumps in the arm and in the apply bodies, flipped one at a time, 63 change a row, 54 are not
reached (votes G, E and O, the buffers of empty names and of names over 100 bytes, unwinding) and none survives
([mutants.tsv](mutants.tsv)).

Python serves the allocator, the memory functions, the halt of a market (`0x2bee760` and copies, recorded) and the drop of
a refusal (recorded).

## Implementation and comparison

hl-node refused every block with a vote `XX`. It now takes the vote for the trackers `v` and `d`:

- `v`: `L1Votes::set_signer_fraction` stores the fraction, decides with `action_dispatch::l1_vote_recheck` and applies the
  votes. The test `a_new_policy_changes_the_state_as_in_the_interpreted_node` replays all 34 rows in blocks, from the votes of
  the validators to the decided policy, and compares the reply, the fraction, the decided votes, the halted markets,
  the state of the DEX, the reserved names and the restricted users.
- `d`: `l1_validators::set_member_fraction` finishes the open deposits and credits them. Its test replays the 249 set steps of
  [RE-009-i3923-deposit-recheck-credit-115](../RE-009-i3923-deposit-recheck-credit-115/README.md) and compares each credit in
  order, the accounts that a deposit opens, and the balance of the bridge.

Eight mutants of this Rust code were built and run against these tests and the one for unknown trackers, and all were
killed: stop at a refusal, votes in reverse, the old fraction kept for new votes, a disabled tracker that decides, small
deposits credited, the second number dropped, no deposit credited, and a policy set before the vote is decided.

## Limits

- hl-node does not have the trackers of hash signatures (`l` and `a`) and still refuses a block with a vote for them.
- For `v`, #115 also stores the second number of the policy in the tracker and in each vote. hl-node does not keep it. No
  read of it is known. For `d` it is kept (`hsc.i`).
- A decided vote on state that hl-node lacks (E for token 0, a new halt in the main DEX while there are TWAP or trigger
  orders) refuses the block, as it does when the vote comes from a validator. hl-node also applies votes G and O and halts
  markets of the main DEX here, but no scenario compares them in this path.
- The replay leaves out one row detail: hl-node keeps no tracked vote without a voter (`closed_and_expired` has one).
- No gate changes. `identity` stays false.
