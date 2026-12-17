# RE-008 #3926 consensus request completion

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 1cf71f84b2df0528498ade0ca20570a7ec842654. Independent MIT Rust.

## Evidence

Change types: non-ui
Proof of change: before.log shows the pre-format harness against the original missing transition. The new complete function in voting/request/state.rs clears pending and refreshes previous on a hit, preserving request time, word and reasons. Misses leave the book intact.
Test results: 93 consensus tests passed, prior request-reasons replay unchanged. Each of two optimized builds matched 12/12 logical results derived from both write sites. All 21 instruction mutations rejected.
Runtime logs: after.log records source and target hashes and test lines. trace.log contains tool versions, ELF VA instructions, actual FDE bounds and hashes, negative controls and output digests. Only synthetic independent Rust runs.

## Reproduce from repository root

    p=research/work-items/RE-008-node115-hotstuff-vote-and-qc
    q=$p/request-completion-2e0a925
    python3 "$q/trace.py" | diff - "$q/trace.log"
    python3 "$p/request-reasons-2e20050/trace.py" | diff - "$p/request-reasons-2e20050/trace.log"
    cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml

Existing Cargo.lock. Standalone harness uses rustc +1.95.0 --edition=2024 -O in two temporary directories. Output comparison only.

## Observations and scope

The handler saves RSI at rsp and passes that state to voting. The vote path passes state+0xb8 to 0x2e20050 which searches +0x228 with 0x24c7c50. Both handler branches search the same +0x2e0 descriptor. A tree hit returns a value pointer from 0x2440270. The other path checks index against length then wraps head plus index once and addresses a 96-byte row after its 32-byte key. Misses bypass the writes. The clock pointer saved at rsp+0x420 points to state+0xb9c. Its copies at +0x220 and +0x908 feed the respective stores. The second branch passes entry+8 to 0x246c9a0 and records a presence tag.

The oracle decodes each five-instruction sequence against synthetic stack bytes with guards. It projects a zero date as absent per 0x2e204f9, even with nonzero trailing lanes. The harness varies prior presence and pending, checks a one-byte key miss, repeats completion and retries via decide. Completion is an inferred name. The caller supplies the selected hash and clock. Physical lookup, dispatch tags, reason copy internals and later effects remain outside the model. No byte comparison, window or gate claimed. Next resolve the retry duration and calendar boundary.
