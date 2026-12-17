# RE-008 #3926 consensus staged commit boundary

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 2d8f0b6cfa8d79142705eb067cb78b8dcb22eef9. Independent MIT Rust.

Change types: non-ui
Proof of change: before.log shows a missing ancestor incorrectly advancing round 10 to 11. commit.rs now discards the staged chain on a miss, submits reason 2 through the shared request sink and requires the terminating round to equal the prior committed round.
Test results: 112 debug and 4 release commit_requests tests passed across their respective runs. Each profile checked 256 single-bit missing keys at four depths, repeated pending suppression, decision-only rejection and ordered recovery after registration. Six further cases cover physical and zero parent boundaries around round 10. All 25 instruction corruptions detected.
Runtime logs: after.log contains source, target and lock hashes with Rust versions and raw outcomes. trace.log includes ELF VA bytes, FDE extents, tool versions, relocation and mutations. Only offline synthetic Rust executed.

## Replay from root

    d=research/work-items/RE-008-node115-hotstuff-commit-and-quorum
    for p in commit-boundary-2e1903d commit-request-2e15a68; do
        python3 "$d/$p/trace.py" | diff - "$d/$p/trace.log"
    done
    cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
    cargo test --offline --release --locked --manifest-path src/node115-consensus/Cargo.toml --test commit_requests

## Observations and interpretation

The selected header's +0x48 key replaces rsp+0x3c0 at 0x2e163e8. Its zero reduction selects state+0x388. Otherwise a successful lookup computes a saturating successor and compares it unsigned to state+0x380. Greater rounds continue through 0x2e16608. Lesser or equal rounds and the separate zero-key path reach 0x2e1903d. Only equality jumps to the publication sequence at 0x2e16cbe, writing the original parent's round through saved state+0x380.

The four tree and ring failure edges instead reach 0x2e18562. The indirect slot resolves to 0x1560a40 with a normal return at 0x1560a58. On return, RCX points at the saved parent key and R8D is 2 for 0x2e20050. Success carries the result through cleanup to 0x2e15aa8. Suppression skips the append. Neither reaches the round write. See the preceding initial lookup packet for action layout and request helper identity.

Assume valid acyclic admitted blocks, projected header choice, available batches and normal helper returns. zero_hash_round defaults to zero and must be supplied from the snapshot for a nonzero base. The existing round-10 fixture now supplies that field explicitly. This does not resolve equal-round maintenance, physical disposal, dispatch, persistence or compiled equivalence. No gate requested. Next connect the batch failure at 0x2e15fcc to the reason-1 caller at 0x2e16feb.
