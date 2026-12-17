# RE-008 #3926 consensus retained QC to commit lookup

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base b7dfb2547474904cd6f54f30ce230050c32b4de7. Independent MIT Rust.

## Evidence

Change types: non-ui
Proof of change: before.log shows that passing an equal-round conflicting key to the earlier commit_pending interface could commit through round 5. The method in src/node115-consensus/src/commit.rs now reads highest_qc from the same vote state that processed the admitted certificates. Its explicit hash argument is removed. The separate header-only store remains available.
Test results: 118 debug and four release commit_batches tests passed. For all 256 one-bit variants of the retained key, an equal-round conflict followed by a lower QC leaves the original key selected for reason 0 and the committed round at 1. A summary-only control checks absent state, zero digest, equality and replacement by a higher round. All 27 operand mutations detected.
Runtime logs: after.log includes compiler and input hashes, Cargo stdout and synthetic test results. Vendored cfg warnings on stderr. make verify catalogue-check passed before staging. No captured execution, signing or cryptographic verification.

## Reproduce from repository root

    p=research/work-items/RE-008-node115-hotstuff-commit-and-quorum/commit-retained-qc-2e15808
    python3 "$p/trace.py" | diff - "$p/trace.log"
    cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
    cargo test --release --offline --locked --manifest-path src/node115-consensus/Cargo.toml --test commit_batches

To repeat the pre-change failure use the new commit_reads_retained_certificate_after_conflict test and Leader on the base fixture, restoring &[6; 32] as the first commit_pending argument. The synthetic QC is supplied after the admission boundary.

## ELF VA observations

At 0x2e08767 the incoming +0x30 round and +0x48 digest feed certified-round observation before the unsigned compare against state+0x750. The less-or-equal branch to 0x2e0880a skips replacement. The higher path selects state+0x720. The replay tracks register loads and stores from 0x2e088f6 through 0x2e08932, checking all 104 byte origins. The two loads at 0x2e15808 and 0x2e1580f therefore read exactly QC bytes [0x48,0x68), spanning three stores, followed by the zero guard. Both QC branches still call round advancement.

Selected direct callers at 0x2e0b612, 0x2e0ddaf and 0x2e1ab9e pass state in RDI. No unconditional commit after every QC is inferred. FDE extents, raw bytes, call operands and individual corruption results are in trace.log. The three [rsp] operands mutate the REX prefix because mutating the SIB base instead produced an incomplete instruction in the initial control run.

## Limits

An absent Rust QC is treated as no eligible key. This is an initialization convention. No extra validity check on the retained digest is inferred. The supplied projections require admitted consistent headers and a valid snapshot. No compiler placement, relocation closure, full caller scheduling, physical store cleanup or persistence claim. No gate or registration requested. Next recover the success-path per-block batch totals and their consumer at 0x2e171f5.
