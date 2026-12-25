# RE-008 · Vote signature tracker and QC formation (0x2cc00c0, 0x28b1ab0, 0x28ad910, 0x28aa050)

- Component ID: `consensus`
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: none known; the Rust is independently written
- Claim status: behavior of the listed path, by emulation of the target bytes. No byte or source identity is claimed.
- Scope: what the vote arm of the event handler `0x2e098e0` does with an admitted vote, from the return of the
  admission call (`0x2e0dea7`) to the arm's exit (`0x2e0f46b`): signer round, last-voted guard, tracker, quorum, QC
  assembly, QC time, prune.
- Excluded: the arm before that point (`RE-008-node115-hotstuff-vote-and-qc/vote-receipt`), admission `0x27865d0`,
  the processing of the QC (`0x2e08750`) and the proposal attempt (`0x2e13ea0`), which are recorded and not run here
  (the first two calls are covered by `RE-008-node115-consensus-multistep-trace`), the prune's missing-validator
  report, panics and unwinding.

## Reproduce

```
P=research/work-items/RE-008-node115-vote-signature-tracker
python3 $P/verify.py                          # about 90 s; needs work/hl-node-115.bin as tools/x86_115.py does
(cd src/node115-consensus && cargo test --offline --locked --test vote_tracker_trace)
python3 $P/model_controls.py TARGET_DIR       # edits the Rust in place and restores it
```

## Evidence

- `trace.tsv`: 515 steps in seven traces, each on one persistent interpreter memory. Per vote: the effects in order, the
  floor, the map form, all rounds with decision, items and both signer maps (`signer/signature number`), the signer
  rounds and the QC time queue. States of more than eight rounds are reduced to a count and an FNV-1a hash.
- `facts.tsv`: function extents and code hashes, instructions executed in each, the 22 GOT slots and 108 functions
  that run, four constructor instructions and the fraction table.
- `controls.tsv`: 14 byte patches of the target; each changes a step.
- `model-controls.tsv`: 18 edits of the Rust; each makes the replay fail.

Allocator, `memcpy`/`memmove`/`memcmp`, the stake-set lookup `0x595e5c0`, a lazy log static and the lookup error's drop
are harness functions. Every other function on the path is target code, including both map forms.

## Observations

- State +0 is `Option<u64>` floor, then a name string ("votes" in the constructor `0x2e1b6b0`), the round map at +0x28,
  the validator count fraction at +0x48 (from the f64 table `0x458800`: 0.6, 0.0, 0.001, 0.6) and 0.9 at +0x50.
- `0x2cc00c0` refuses rounds below the floor. When a vote decides round `r >= 95`, rounds below `r - 95` are
  dropped (`0x28ad910`) and the floor becomes the larger of the old one and `r - 95` (P12, P14, P19, P23).
- Votes are grouped by (block hash, parent round, validator-set round), so the same hash with another parent round is
  another item (Q14). A voter with stake is entered in the first signer map, a voter in the validator key set in the
  second (W04 to W06: either can hold without the other).
- Quorum `0x28aa050`: more than two thirds of the stake in the first map, then more than fraction × validators in the
  second. Exactly two thirds fails (W15); fraction zero skips the count (W16).
- The deciding vote returns a copy of the first map. The QC is (first map, the vote's hardfork pair, vote round, parent
  round, validator-set round, hash); its round and the state clock go to the FIFO at +0x6d0 (limit 100,000).
- Votes for the decided item are still stored and a repeated voter replaces its signature (Q10, Q11), without a second
  QC. Votes for another item of a decided round are dropped (Q12, Q13). Before the decision one voter can count for
  several items of a round (Q07); nothing here reports the equivocation.
- A voter with more than 2,199 (0x897) signatures on undecided items opens no further item (O05); votes for existing
  items stay possible (O06, O09).
- The proposal attempt follows only if `0x2e08750` returns true. The arm does not call the commit `0x2e157c0`.
- A quorum that already holds before a vote is stored yields no QC (C10, C11). It needs a stake set that changes under
  one validator-set round, which the traces force and the node should not produce.

`RE-008-node115-vote-quorum-variants` matched the body of `0x28aa050`; this packet shows its result on real maps.

## Implementation and comparison

`src/node115-consensus/src/voting/vote_tracker.rs` holds the tracker and the QC time FIFO.
`HotStuffVoteState::record_admitted_vote` is the traced span; `handle_signed_vote` joins it to the staleness checks,
`admit_signed_vote` and `process_certificate`. `tests/vote_tracker_trace.rs` replays all 515 steps and compares floor,
rounds, items, signatures, signer rounds, QC times and QC. A second test sends whole votes through admission with
a mock signature check (no keys) and covers the 20 ms acceptance of late votes.

## Results and limitations

All steps match. Not shown: the real signature check inside this chain, eviction from the QC time FIFO in this
state (`RE-012-node115-consensus-recent-insert` covers the function), behavior on allocation failure, and which network
each entry of the fraction table belongs to.

Next question: run this span and `0x2e08750` on the state of `RE-008-node115-consensus-multistep-trace`, so that votes
rather than ready-made QCs drive its round advances and commits.
