# RE-008 #3926 · Does storage failure suppress the proposal commit check?

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base 751a7625d5d3e169f792525d60779c8e720b02cc. Refresh to
0b8b16fc79a5897a49d7274346362b524dcb8c4d left the crate and packet unchanged.

## Evidence

Change types: non-ui
Proof of change: The existing receipt projection ends at the proposer update
or returns a storage error. Independent Rust in src/node115-consensus/src/voting.rs
now provides handle_admitted_proposal to run the shared commit check on
the resulting state and report both outcomes separately.
Test results: The two new tests in tests/commit_batches.rs failed to compile
on base (E0599), then passed in debug and release. All 19 tests across
four debug targets passed, including those two. Skipping commit on error
failed one test. Moving commit before receipt failed both.
Runtime logs: before.log, after.log and mutant.log contain input hashes,
commands, stdout, error diagnostics and exit codes. Vendored cfg warnings
omitted. trace.log contains original ELF VA bytes, relocations, three FDE
hashes and detections for 19/19 individual bit flips on instruction copies.

## Static observations

* Following the admitted QC selection in ../proposal-receipt, 0x2e0f383
  loads RDI from [rsp] for 0x2e08750. A 0x178-byte copy precedes the
  registration call at 0x2e0f3bd. Its output starts at rsp+0x220.
  Callee stores at 0x2e1dc9a and 0x2e1f12f set the outer byte to 1
  and 0 respectively. The inner error byte at +8 is separate.
* The byte comparison at 0x2e0f3c2 splits the normal returns. Zero
  reaches the state+0x988 entry write at 0x2e102b2 and jumps from
  0x2e102b5. Nonzero passes the inner payload to 0x2dfa490 and jumps
  from 0x2e0f3dd. Both jumps target 0x2e0b60e, which reloads RDI from
  [rsp], calls 0x2e157c0 once at 0x2e0b612 and jumps to 0x2e0f46b.
* The callee reads the committed round at +0x380, retained digest at
  +0x768/+0x778 and pending collection at +0x2c0. See the sibling
  RE-008-node115-hotstuff-commit-and-quorum packet for the retained
  QC copy and walk. The trace includes the reason-zero request call,
  consecutive and increasing round guards and exact boundary comparison.

## Interpretation and limits

With round 1 committed and QC 6 retained, inserting block 6 carrying
QC 5 makes rounds 2 through 5 committable immediately. With no retained
QC, processing QC 5 before an injected storage failure leaves the
proposer map untouched and permits commit through 4. Missing block 5
instead produces a reason-zero request and preserves round 1.

These are synthetic post-admission snapshots. The callback supplies the
outer result. No claim that any particular inner error passes earlier
guards. In particular 0x2e0b4c9 and the two pending lookups can route
stale or duplicate inputs around admission. The admission failure at
0x2e0eefb also shares a tail but skips QC processing and is excluded.
No captured execution, signatures, timer or quorum work, full dispatch,
unwind behavior, persistence, compiled-byte comparisons, masks or gate
claim. Next establish which registration errors survive the earlier guards.

## Reproduce from repository root

Linux x86-64, Python 3.12.3, Capstone 4.0.2, GNU readelf 2.42,
stable Cargo and rustc 1.97.1. The trace reuses the digest and FDE checks
in ../ancestor-batch-exclusion/trace.py. Use a fresh ignored copy for
the three expected failures below.

```sh
p=research/work-items/RE-008-node115-hotstuff-vote-and-qc/proposal-commit
c=src/node115-consensus
python3 "$p/trace.py" | diff - "$p/trace.log"
cargo +stable test --locked --offline --manifest-path "$c/Cargo.toml" --test commit_batches proposal_commit
cargo +stable test --locked --offline --manifest-path "$c/Cargo.toml" --test commit_batches --test vote_certificate --test commit_requests --test highest_qc
cargo +stable test --locked --offline --manifest-path "$c/Cargo.toml" --release --test commit_batches proposal_commit
m=work/receipt3926/mutant
mkdir -p "$m/tests"
cp -R "$c/src" "$c/vendor" "$c/Cargo.lock" "$m/"
cp "$c/tests/commit_batches.rs" "$m/tests/"
sed 's|path = "../node115-|path = "../../../src/node115-|g' "$c/Cargo.toml" > "$m/Cargo.toml"
git show 751a7625d5:"$c/src/voting.rs" > "$m/src/voting.rs"
cargo +stable test --locked --offline --manifest-path "$m/Cargo.toml" --test commit_batches proposal_commit
sed 's/let commit = self.commit_pending(batches, requests);/let commit = if receipt.is_ok() { self.commit_pending(batches, requests) } else { crate::commit::TwoChainCommitOutcome::NoCommit };/' "$c/src/voting.rs" > "$m/src/voting.rs"
cargo +stable test --locked --offline --manifest-path "$m/Cargo.toml" --test commit_batches proposal_commit
sed '/let receipt = self.process_admitted_proposal/{h;d;}; /let commit = self.commit_pending(batches, requests);/G' "$c/src/voting.rs" > "$m/src/voting.rs"
cargo +stable test --locked --offline --manifest-path "$m/Cargo.toml" --test commit_batches proposal_commit
```
