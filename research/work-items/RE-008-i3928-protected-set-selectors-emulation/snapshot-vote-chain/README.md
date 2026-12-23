# RE-008 #3928 — Does a newly jailed voter lose its snapshot weight?

Linux x86-64 node #115 staking, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and interpreter revision b6d630bff3bc13168b74130e24bb48e812ec860c.
Independent test in src/node115-staking/tests/protected_set_selectors_115.rs.
Existing locked Cargo dependencies and tools/x86_115.py. Only synthetic state.

## Reproduce

From the root with versions in target.log run

```bash
set -eo pipefail
d=research/work-items/RE-008-i3928-protected-set-selectors-emulation/snapshot-vote-chain
bash "$d/check.sh" | diff -u "$d/target.log" -
for opt in '' --release; do
  cargo test --locked --offline $opt --manifest-path src/node115-staking/Cargo.toml --test protected_set_selectors_115
done
```

## Evidence

- Change types: non-ui
- Test results: tests.log records five passing debug and five passing release tests.
- Proof of change: the previous peer-quorum-guard fixture supplied weights and
  recorded a jail call for a separate run. Here one machine interprets all three
  actions per case including the actual indirect builder call via 0x64e8d08,
  vote insertion, drain and direct dated jail on the same staking state.
- Runtime logs: target.log contains authenticated FDE ranges, unmasked call
  bytes, relocation, intermediate maps and the in-memory 0x422e3de control.
  Columns give peer jailed after first vote, protected target, voter, then
  pending votes, jailed signer bytes (decimal), deadline, drain and jail entries.
  Changing quorum multiplier 3 to 2 leaves the third vote pending.

## Implementation and comparison

The epoch row holds minima 1/1/1 against current stakes 100/1/1. Reading
the returned ring at rsp+40 before 0x3c3c58b shows 333 each on all nine
steps. Inserting signer a1 into +0x180 after its vote leaves the two-vote
boundary pending. Third vote c1 drains +0x98. With both owners protected
the old +0x1a8 deadline survives. Either removing target protection or
leaving the peer clear yields the middle deadline and jailed signer 91.
Rust select_epoch_owners, signer_weights and vote_to_jail_from_snapshot
agree throughout. No production change needed.

## Results and limitations

Three synthetic chain-3 ring scenarios. The epoch lookup returns a supplied
row, A is empty, B is a supplied initialized two-key cell. Allocator and
memory primitives use the existing tracker harness. No captured execution,
tree promotion, panic, linked identity, new byte registration or gate claim.
Base make doctor passed. Base make verify failed on the nonce.rs digest in
node115-agent-erase-state and catalogue-check reported overlapping target
windows in tools/byte_progress.py:498. Both are outside this change.
