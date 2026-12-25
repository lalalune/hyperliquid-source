# RE-009 #3923 ABCI history split physical inputs

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at e34ed8f67870e7558a932fcd2628a126e1954ab1. Static ELF VAs.

## Evidence

Change types: non-ui
Proof of change: ../split-spans assumed head and both slice lengths.
Both split FDEs at 0x4de4560 and 0x4de55d0 take capacity C from input
word zero, preserve it in r13 across rank and allocation, load length
N at +24 and subtract rank K into r15. After successful allocation
r12 restores K to rax. Zero suffix sets destination to 8 and skips
allocation. Both paths spill N-K and test N. Empty input zeros rdx,
r13 and r12, bypassing the head load. Under the SysV callee-save
contract, for nonempty valid input the following block supplies the
remaining coefficients at the copy join.

1. Load head at +16, subtract C once if head >= C, yielding H.
2. Form C-H then subtract it from N. Unsigned above selects a wrapped
   input with r13=C and r12=N-(C-H).
3. Otherwise set r13=N+H and clear r12, including exact fit.
   Thus r13=H+min(N,C-H) in both cases. The copy join subtracts H.

Runtime logs: results.json and tests.log (checkout prefix redacted).
Replay at repo root with Python 3.12.3, Capstone 5.0.7, GNU readelf
2.42 and Rust/Cargo 1.95.0 on Linux x86-64.

    d=research/work-items/RE-017-node115-digest-reference-handoff/split-inputs
    python3 -B "$d/verify.py" | diff -u "$d/results.json" -
    CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo test --locked --offline --release --manifest-path src/node115-digest-reference-handoff/Cargo.toml --test split_inputs --test history --test demotion -- --nocapture

## Implementation and comparison

Test results: both 48-byte ranges starting at 0x4de468c and 0x4de56fc
agree raw. Two clean offline history-rank ThinLTO builds with overflow
checks agree on extracted evidence. Rust timer.rs VoteHistory::split_off
at 0x1c28b (block entry) agrees on 44/48 bytes. Differences at offsets
30,31,44,45 fall in rel32 fields [30,34) and [44,48). Both branches
resolve to the copy join at FDE +0x38f (Rust +0x23a). Twelve mutations
rejected across the three blocks. Replay also requires exact prior
split-spans records for both target and compiler.

Four Rust tests passed. New split_inputs covers every rank for each
length and head at capacities 0..16 inclusive and 31,32,33,64.
202864 checks of both halves include 297 empty, 67621 contiguous
early, 63140 wrapped early, 8666 at the first slice end and 63140
past it. Opaque row words distinguish copies and keys cross 2^63.
The prefix keeps its capacity, physical slices and nonempty start
address. Suffix storage is packed to its length.

No captured execution, dynamic allocation proof, invalid deque claim,
registration or gate. Full FDE differences in history-rank remain.
Next trace the tree demotion stop branch through destructor cleanup
when the first opaque value word ends iteration early.
