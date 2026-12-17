# RE-008 #3926 consensus vote request handoff

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base ac063e196bacd11cdf653d713d8370b97f2b0a59. Independent MIT Rust, rustc 1.95.0 (59807616e), existing Cargo.lock.

## Evidence

Change types: non-ui
Proof of change: the base physical-store API stopped at MissingTxBatch without exposing the cursor or appending a request. HotStuffVoteState::try_vote_with_requests in src/node115-consensus/src/voting/request.rs now uses the same two-pass vote walk in voting.rs and projects the conditional action.
Test results: 12 prior vote_batches tests on base. 92 consensus tests passed after, including eight new combinations in one test. All 18 single-bit mutations detected.
Runtime logs: before.log, after.log (test lines), trace.log (FDE bounds, hashes, selected raw VA instructions and negative controls). Offline synthetic inputs only.

## Reproduce from repository root

    q=research/work-items/RE-008-node115-hotstuff-vote-and-qc/vote-request-handoff
    python3 "$q/trace.py" | diff - "$q/trace.log"
    cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
    # Base baseline adds --test vote_batches. Test logs filtered with grep -E '^(test |running )'.

## Observations and limits

0x2e07d46 passes a zero variant and the current header to 0x57e8d40,
which writes 32 bytes at rsp+0x1f8 in the caller. Parent iteration
refreshes that destination at 0x2e07f27 or 0x2e07f40. On first lookup
miss the batch key slot at rsp+0x80 becomes output storage. RCX passes
the separate header-derived value, RDX the 12-byte clock copy and R8D
reason 3. A zero result skips the append. Success returns the key and
store+0x2c8 word, with caller tag (high bit | 1) + 6 and stride 376.
Tests distinguish candidate, two ancestors and committed boundary, two
missing keys, fallback hit, queue preservation and suppression.

PendingBlockHeader.block_hash is assumed to hold this payload digest.
Clock and decision remain callback inputs through captured state. The
legacy decision-only APIs ignore effects. No digest implementation,
physical allocation, opaque union tail, async delivery, byte comparison,
registration or gate claimed. Next resolve reason insertion and time
suppression in 0x2e20050.
