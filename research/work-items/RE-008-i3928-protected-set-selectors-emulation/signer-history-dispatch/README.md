# RE-008 #3928 — Can an excluded signer's pending vote still cause a jail?

Linux x86-64 node #115 staking, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and offline interpreter revision 7559280a19785df9aaca101db7d1d2a283b3d900.
Independent Rust comparison in src/node115-staking/tests/history_membership.rs.

## Reproduce

From repository root with tools in target.log and existing locked dependencies

```bash
set -eo pipefail
d=research/work-items/RE-008-i3928-protected-set-selectors-emulation/signer-history-dispatch
bash "$d/check.sh" | diff -u "$d/target.log" -
for opt in '' --release; do
  cargo test --locked --offline $opt --manifest-path src/node115-staking/Cargo.toml --test history_membership
done
cargo test --locked --offline --manifest-path src/node115-staking/Cargo.toml
```

## Evidence

- Change types: non-ui
- Test results: tests.log contains eight debug and eight release passes.
  All 161 staking debug tests passed locally.
- Proof of change: snapshot-vote-chain started after admission and supplied
  the epoch. This replay enters 0x2b70940 with a synthetic exchange and
  follows both RELATIVE slots, the actual 0x3be6f50 predecessor searches
  and both 0x4224b30 calls when reached. No supplied membership decisions,
  history results, weights or jail calls.
- Runtime logs: target.log records FDE bounds, unmasked focused instruction
  bytes, slot referents and six actions twice. Output gives clock, signer,
  lookup keys in order, wrapper tag, peer builder call reached, pending
  signer bytes and number of deadlines. Only offline interpretation.

## Implementation and comparison

At +0xd88 the staking prefix holds owner 1 live. The +0x48 history ring
starts at physical slot 3 of 4 with keys 1800, 1801, 1802 and anchor zero.
At clock 1999 the gate substitutes live state at 0x3c3b2ea. Signer 11
passes, but 0x3c3c565 skips the vote on the second miss. Signer 12 fails
with tag 15 and 0x99. At 2000 owner pair 1/2 admits 11 and records a vote.
At 2001 owners 2/3 reject 11 and admit 12. Both votes remain pending,
consistent with 11 having lost its weight. An empty historical row at
2002 rejects 11 despite live membership. The Rust StakingView test checks
each status and map, including unchanged state on every rejection.

## Results and limitations

Changing displacement byte 0x3be6f7f from 38 to 37 hex in interpreter memory
delays the cutoff by one. At 2001 both votes then resolve 1800, draining
and writing signer 13's deadline. The Rust positive control uses clock
2000 to select the same row. Existing semantics agree. The target ring
wraps physically while Rust consumes its logical order. Chain 4 uses
an empty selector fixture, tracker allocator and memory shims. No tree,
unwind, whole-function compiled identity, registration or gate claim.
