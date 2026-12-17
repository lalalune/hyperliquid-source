# RE-008 #3926 consensus vote ancestor timestamp order

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 69fbe71eb6183cdbf7a114abd5f3439d323d37c7. Independent MIT Rust.

Set d=research/work-items/RE-008-node115-hotstuff-vote-and-qc/ancestor-time-order

## Reproduce

From repository root on Linux x86-64 with the locked consensus crate.
Tool versions appear in trace.log and after.log.

```sh
python3 "$d/trace.py" | diff - "$d/trace.log"
python3 "$d/../verify.py"
cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make verify catalogue-check
```

For before.log run the same tests with the base voting.rs and append
--test vote_batches. Logs retain test stdout without trailing blank lines.
Build stderr includes existing vendored cfg warnings. Static analysis only.

## Evidence

Change types: non-ui
Test results: 44 passed, ten single-bit changes detected.
Proof of change: two base failures emitted votes for equal ancestor times
and an epoch-valued genesis child. Both now reject.
Runtime logs: before.log, after.log, trace.log.

## Implementation and comparison

trace.log pins ELF VAs, FDE, body digest and raw instructions. At
0x2e07d19 rbp starts at the candidate. The round derived by saturating
increment at 0x2e07d32 stops the loop at or below state+0x380. At
0x2e07e44 r8b records whether the 32-byte parent hash is nonzero.
Tree and ring lookups converge at 0x2e07eeb. Zero hash substitutes
(0xf6401a,0,0), interpreted as the epoch in this model. Signed day
then unsigned second and fraction comparisons require strict increase.
The failure paths at 0x2e07f31 and 0x2e07f48 reach the return. Success
moves the lookup result to rbp and repeats at 0x2e07d1c for nonzero hash.

src/node115-consensus/src/voting.rs follows the same links before the
separate completeness check. tests/vote_batches.rs covers equal and
reversed times, the committed endpoint and genesis. Strict decrease
towards parents bounds this walk even for cyclic input.

## Results and limitations

Assumes internally consistent decoded block_round and ordinary nonnegative
epoch nanoseconds. Packed calendar errors, missing-parent side effects,
helper closure and compiled identity remain open. No masks, two-build
comparison, window or gate requested. Next trace local batch availability
on the same loop at 0x2e07db3.
