# RE-001 #3906 foundation-18 — sampled elapsed seconds

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested parent 6cf2b2153981f34de32287dd889f42f70ecd5729. Independently authored MIT Rust and checks.

## Evidence

Change types: non-ui

Proof of change: The registered subtraction body already has 198/198 linked bytes
(RE-002-node115-std-table-link). The seed catalogue is empty. The FDE index
points to the helper and a caller with no overlapping byte window. The new
result is the caller's sampled output, including unsigned conversion past
i64::MAX and separate binary64 rounding of seconds and the fraction.

Runtime logs: offline.log contains full Capstone partitions, xrefs, data, FDE
hashes, raw sample bits and negative controls. No captured execution.
Test results: Five Cargo tests and 5,184 pairs each at opt levels 0 and 3.
From repository root with Linux AMD64, Python 3, Capstone 5.0.7 and Rust 1.95.0:

```sh
p=research/work-items/RE-001-node115-part-foundation-18-proof
make doctor
make verify
CARGO_TARGET_DIR=work/cargo18 cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-timespec-difference/Cargo.toml
python3 -B "$p/verify.py" > work/replay18.log
cmp "$p/offline.log" work/replay18.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observation and interpretation

The verifier parses .eh_frame independently of the index and follows branch
successors with calls treated as fallthrough except the terminal overflow call.
At 0x15642f0..0x1564395 (165 bytes, 42 instructions) the caller saves RDI/ESI,
passes 1 to 0x5c842e0 at 0x1564301 and stores RAX/EDX first, saved input second.
At 0x1564324 it calls 0x5c84210 with result storage at rsp+32.
The latter FDE (198 bytes, 58 instructions) compares signed seconds and
unsigned nanos, borrows when needed, swaps on reverse order at 0x5c8429d
and XORs the low tag bit via 0x453aa0. See RE-012-timespec-difference-115
for normalized domain and RE-002-node115-std-timespec-source for clock context.

The caller zeros xmm0 and xmm1. Nonzero tag bypasses conversion and yields
positive zero. Zero tag selects seconds at rsp+40 and nanos at rsp+48.
UNPCKLPS at 0x1564358 combines the two unsigned 32-bit halves with exponent
words from 0x451210. SUBPD removes 2^52 and 2^84 from the two lanes using
0x450170, leaving low and high times 2^32 respectively. ADDSD rounds their
sum before adding nanos divided by 1e9 (0x458d50). Both UCOMISD sites read
positive infinity at 0x459010. Normalized inputs produce finite values below
2^65, so neither infinity nor unordered input needs a separate Rust branch.

Inference: the saved argument is a start sample. src/elapsed.rs takes both
samples explicitly and uses the no_std library's Timestamp::difference and
core Duration::as_secs_f64. The existing std probe only prints signed magnitude.
The existing node115 and target_vectors tests cover normalized subtraction and
invalid input. tests/elapsed.rs and this packet's probe import the new module
directly. It is not exported by lib.rs. An initial inline edit failed make
verify because RE-012-timespec-difference-115 pins lib.rs. Restoring that
file preserved its exact digest and avoided changing prior evidence.

Python computes the signed interval in integer nanoseconds and independently
forms both binary64 lanes from the decoded operands under default nearest-even
rounding. The Cartesian product includes 1 ns borrows, 32-bit splits, ties
around 2^53 and both i64 limits. Post-authentication single-bit mutations of
the real divisor and exponent bytes disagree on 802 and 5,184 cases respectively.

An exploratory rustc +1.95.0 --crate-type lib -O --emit=obj wrapper around
Instant::elapsed().as_secs_f64() with an infinity check emitted 95 bytes and
a GOT call to Instant::elapsed, missing the two direct calls. No compiler
identity, masks, native ABI, clock/error behavior, exhaustive caller census
or new registrable byte credit claimed. No gate changes.
