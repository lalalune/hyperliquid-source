# RE-008 #3926 consensus initial commit lookup requests

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 11ce31103f780a177922a4c1ace3d490703407bf. Independent MIT Rust.

Change types: non-ui
Proof of change: before.log shows a stored all-zero key advancing the round. commit.rs now exits on zero and offers a request-aware entry using voting/request.rs for missing certified blocks and parents.
Test results: 97 debug tests and two release commit_requests tests passed. Each profile checked all 256 single-bit keys across both misses, coalescing with reason 4, completion, retry boundary and subsequent registration. All 26 instruction mutations detected. Five copy omissions lost 24, 24, 128, 64 and 8 keys respectively.
Runtime logs: after.log records Rust tools, source and input hashes and test outcomes. trace.log records raw ELF VA instructions, FDEs, body digests, static tool versions and corruption results. Only synthetic Rust ran.

## Replay from repository root at this change

    p=research/work-items/RE-008-node115-hotstuff-commit-and-quorum/commit-request-2e15a68
    python3 "$p/trace.py" | diff - "$p/trace.log"
    cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
    cargo test --offline --release --locked --manifest-path src/node115-consensus/Cargo.toml --test commit_requests

## Evidence and limits

0x2e15826 reduces the two halves at state+0x768 before any lookup. All zero lanes exit. A null tree, exhausted search, ring miss or out-of-range index reaches 0x2e159ed. On hit the selected header's +0x48 parent undergoes the same zero guard. Its misses instead restore saved pieces at 0x2e16c81 and join at 0x2e15a1b. Both copies overlap byte 3. R8D is cleared for 0x2e20050, RCX points at the reconstructed key and RDX at the saved state+0xb9c clock. Only a nonzero return tag leads to the high-bit-plus-seven action and length increment. The projected action preserves the initialized prefix only.

Assume valid logical store and projected certificate key, clock and word. No physical allocation, dispatch, deeper dependency handling, compiled comparison or gate claimed. Next resolve the missing deeper ancestor at 0x2e18562.
