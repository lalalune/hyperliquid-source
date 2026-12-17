# RE-008 #3926 consensus retry clock

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base abcde81632be83f517ccc31dd24b42a89ec982f7. Independent MIT Rust.

## Reproduce from root

    p=research/work-items/RE-008-node115-hotstuff-vote-and-qc
    q=$p/request-retry-2e20527
    python3 "$q/trace.py" | diff - "$q/trace.log"
    bash "$p/proposal-time-limit/replay.sh" | diff - "$p/proposal-time-limit/trace.log"
    cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml

The script uses the existing lockfile and separate temporary Cargo release builds with rustc +1.95.0 --edition=2024 -O for the synthetic harness. Only reconstructed Rust executes. The comparison is output equality.

## Evidence

Change types: non-ui
Proof of change: before.log records the missing timed_requests API. voting/request.rs now uses the shared packed calendar in voting/proposal_time.rs for the retry check. tests/vote_batches.rs completes a proposal later than submission, then attempts a vote one nanosecond early, at equality and while pending. Only equality appends.
Runtime logs: after.log records source and input hashes and focused tests. trace.log records ELF VAs, FDEs, helper relocations, raw instructions, table bytes, tool versions and input/output hashes.

## Interpretation

The MOVSD at 0x2e20527 reads binary64 1.0 at 0x4592b0. Exponent 0x3ff takes the whole seconds arm at 0x15edae7 with zero mantissa. The clamp preserves one billion nanos. The positive delta strips the extra leap billion at 0x162aa0c. A carry past 86399 adds one day. Checked date failure selects the maximum triple at 0x4679d0. The first unequal lane controls early rejection. A pending byte still suppresses a second submission after equality.

The oracle uses absolute days and the target's cycle tables while Rust advances ordinal and weekday. For 804 years, three dates and five clock inputs it probes the previous time, deadline minus one nanosecond and equality. The synthetic extra-second representation exercises the time helper independently of historical leap events. Times outside valid packed inputs are excluded. Physical request map conversion, state synchronization and asynchronous delivery remain open. No compiled window or full gate requested. Next trace the separate reason 4 vote request at 0x2e082a4.

Test results: 94 consensus tests passed. Both builds matched 36,180/36,180 action sequences including 12,062 accepts (two extra at the saturated upper date with extended fractions). All 14 instruction edits detected. Earlier 14,472 proposal outputs unchanged. make verify passed. catalogue-check reported stale shared README.md.
