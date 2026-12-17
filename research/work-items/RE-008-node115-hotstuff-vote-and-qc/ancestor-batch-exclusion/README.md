# RE-008 consensus #3926 — exclude batches in uncommitted ancestors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base 5c03735e278e53d954361ab5686127631f058399. Independent MIT Rust
in src/node115-consensus/src/voting.rs. No external source or runtime input.

## Reproduce

From repository root on Linux x86-64, with versions in trace.log and after.log.

```sh
p=research/work-items/RE-008-node115-hotstuff-vote-and-qc/ancestor-batch-exclusion
python3 "$p/trace.py" | diff - "$p/trace.log"
python3 "$p/../verify.py"
cargo test --locked --offline --manifest-path src/node115-consensus/Cargo.toml
make verify catalogue-check
```

For before.log run the same cargo command with --test vote_batches on the
base with the new tests/vote_batches.rs through the first two tests only
(omit the third test using the new variant). Output starts at the test run.
after.log gives source identities and filtered results. Only Rust fixtures
and static readers run. No captured process or network.

## Evidence

Change types: non-ui
Test results: 38 tests passed including three new cases. Parent verifier
passed 9 windows and 6 controls. trace.py detects four single-bit edits.
Proof of change: before.log shows the vote moving (last round, deadline)
from (2,3) to (4,50000004) on a grandparent hit. Now both fields remain
unchanged on parent and grandparent hits. A committed match and all 256
individual bit changes allow voting with otherwise eligible inputs.
Runtime logs: before.log, after.log and trace.log (offline).

ELF VAs, FDEs, exact bytes and memcmp relocation are in trace.log.
0x2e20d97 bypasses the 32-byte insertion loop at or below the floor.
Equality returns the collection at output +8 with tag zero (0x2e2100e).
0x2e0808b passes rsp+0x80 for this result, then moves the three words to
rsp+0x50. Following the provider success tag 0x2e, 0x2e0821a queries that
tree for the candidate at rsp+0x280. 0x243c7c0 compares 32 bytes, returning
non-null on equality and zero on miss. A hit takes 0x2e08617 through cleanup
to ret at 0x2e08069 before the final payload cap or vote state updates.

## Implementation and comparison

The ancestor hash list was discarded. try_vote now uses an ordered set and
returns BatchInUncommittedAncestor on the first hit. This diagnostic is a
Rust inference. The target takes an early exit. The existing availability
pass stays ahead of the walk. Tests also cover an oversized earlier batch.
No new dependencies or masks. No compiled comparison or two-build claim.

## Results and limitations

Scoped semantic repair only. Other provider checks are assumed successful,
native allocation and cleanup are unmodeled and the chain fixture is synthetic.
No window registration or gate requested. Next trace the separate state
collection at +0xd8 reached on a miss.
