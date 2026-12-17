# RE-008 #3926 consensus state exclusion during voting

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 54c4f519809f9e7a1abfc5ca6f993586f4aeef36. Independent MIT Rust.

## Reproduce

From the repository root, offline, using versions in trace.log and after.log.

```sh
p=research/work-items/RE-008-node115-hotstuff-vote-and-qc/state-batch-exclusion
python3 "$p/trace.py" | diff - "$p/trace.log"
python3 "$p/../verify.py"
cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make verify catalogue-check
```

For before.log add only the excluded_batches field and first new test to
the base and append --test vote_batches state_batch_hit to the cargo command.
Logs retain test output from the run, excluding build chatter.

## Evidence

Change types: non-ui
Test results: 40 tests passed. Seven changed instructions detected by replay.
Proof of change: before.log records round 4 and deadline 50000004 after
a state hit. The same input now preserves round 2 and deadline 3.
Runtime logs: before.log, after.log and trace.log. Only static reads and
synthetic Rust tests, no captured execution.

trace.log records ELF VA bytes, three FDEs and the memcmp binding.
After the ancestor miss, 0x2e08234 compares state+0xd8 against 1<<63
constructed at 0x2e07a88..0x2e07aa3. Equality selects the tree at +0xe0
with a non-null hit from 0x243c7c0. Otherwise 0x24c58a0 searches up to
two spans of 32-byte keys. AL bit zero clear and RDX below the length
at +0xf0 are both necessary for a hit. Each path passes the same stack
key and routes a hit to 0x2e08617 before the size addition at 0x2e080db.
Both complete helpers already have foundation windows in the registry.

## Implementation and comparison

src/node115-consensus/src/voting.rs models both valid, sorted representations
as one logical BTreeSet. Callers supply the keys, default empty. The outcome
name is inferred. Tests cover 256 one-bit neighbors, same-key precedence,
earlier state hits and final payload cap ordering. No dependencies added.
No compiled comparison, masks, two-build result, registration or gate claim.

## Results and limitations

Collection population, malformed representation handling, allocation,
provider failures and caller identity remain open. Next trace the vote
drift comparison and conversion helper.
