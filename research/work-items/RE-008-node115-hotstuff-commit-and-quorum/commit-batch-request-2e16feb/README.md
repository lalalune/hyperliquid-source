# RE-008 #3926 consensus commit batch availability

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 775f121215acd3bd033eb30ddea65eb4a156d0e5. Independent MIT Rust.

## Evidence

Change types: non-ui
Proof of change: before.log records the header-only store advancing to 5 with an unavailable batch on block 3. HotStuffVoteState::commit_pending in src/node115-consensus/src/commit.rs now checks pending headers against the two physical batch maps during the existing commit walk. It requests the owner before any lower missing ancestor and leaves the committed round unchanged.
Test results: 114 debug tests and two release commit_batches tests passed. Each profile flips each of 256 key bits at four depths with two attempts per case. Checks include action tag, key, word, reason, pending suppression, primary ring and fallback tree, empty list, retry, and skipping the certified and boundary payloads. All 24 instruction mutations detected.
Runtime logs: after.log records toolchain, source and lockfile hashes and raw offline Cargo stdout. trace.log contains ELF VA bytes and FDE hashes. No captured execution. Vendored cfg warnings on stderr. make verify catalogue-check passed before packet staging.

## Reproduce from repository root

    p=research/work-items/RE-008-node115-hotstuff-commit-and-quorum/commit-batch-request-2e16feb
    python3 "$p/trace.py" | diff - "$p/trace.log"
    cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
    cargo test --release --offline --locked --manifest-path src/node115-consensus/Cargo.toml --test commit_batches

For the negative control at base, import CertifiedBlockNode and TwoChainCommitStore from commit and substitute the parenthesized block in baseline.rs for each commit_pending expression in the new test file. Run the debug test filtered to retry_ignores. The adapter transfers only the fields supported by the original store.

## Observations and limits

At 0x2e15d74 the parent record in R12 feeds 0x57e8d40 with output at rsp+0x3c0. Its +8 pointer and +16 count drive a 32-byte stride. Each key copied to rsp+0x1a0 reaches 0x2e1f740. A null return branches to 0x2e16f57, dropping accumulated references. RCX at 0x2e16fd5 points at the saved block digest, distinct from the lookup scratch. R8D carries 1 to 0x2e20050. The success flag reaches 0x2e15aa8 via 0x2e190ef. Suppression skips the append. For deeper iterations the selected parent link replaces the digest at 0x2e163f8 and 0x2e16608 repeats the loop. See sibling commit-boundary-2e1903d for the subsequent round gate and commit-request-2e15a68 for action layout.

Assume admitted acyclic blocks keyed by their computed digest, consistent parent rounds and normal helper returns. Header-only callers still assume available payloads. No physical cleanup, batch totals, persistence, dispatch, compiler comparison or gate credit. Next identify which admitted caller supplies the certified key.
