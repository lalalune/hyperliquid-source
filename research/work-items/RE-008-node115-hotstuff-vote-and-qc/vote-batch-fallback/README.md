# RE-008 #3926 consensus vote batch fallback

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 01cb3b58f01b8470d170035377fb4663a18b0d4f. Independently authored MIT Rust.

## Evidence

Change types: non-ui
Proof of change: before.log reproduces two early MissingTxBatch results by adding the new field and tests alone to the base. after.log covers the corrected caller including ancestor availability and charging the current block only.
Test results: 72 passed. All 23 one-byte mutations rejected. Base make verify passed, catalogue-check failed with stale shared README.md.
Runtime logs: trace.log, before.log and after.log. Only synthetic Rust fixtures executed.

## Reproduce

From the repository root with versions in trace.log and unchanged consensus Cargo.lock.

```sh
p=research/work-items/RE-008-node115-hotstuff-vote-and-qc/vote-batch-fallback
python3 "$p/trace.py" | diff - "$p/trace.log"
cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml --test vote_batches fallback
cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
```

## Observations and interpretation

trace.log includes ELF VA bytes and FDEs. Both 0x2e07db3 and 0x2e08156 pass
state+0xb8 to 0x2e1f740. The first tree's null root and exhausted descent
jump to 0x2e1f877. Its deque search at 0x24c87d0 also takes that edge on
odd AL or index >= length. Hits bypass the second search even for a
zero-size payload. The second tree and 0x24c4f90 deque return null on miss.
The two descriptor offsets relative to state are therefore +0x280 and
+0x2a0. At 0x2e080db the result's +56 word leads to size at +32.
Saturating addition precedes the unsigned strict comparison to 5000000.

HotStuffVoteState::batch_size models these as ordered logical maps of
sizes. tests/vote_batches.rs crosses four primary and four fallback
conditions, including both absent, shadowing and exact cap. The field
defaults empty. Population, physical layout and construction of missing
batch requests remain open. No compiler comparison, masks, new window or
gate claimed. Next compare the complete two-representation lookup.
