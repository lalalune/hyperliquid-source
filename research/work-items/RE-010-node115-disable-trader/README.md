# RE-010 · Restricting a linked trader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. MIT reconstruction.
Static ELF reads and interpreted instructions on detached synthetic memory.
Only the reconstructed Rust code ran natively.

## Question and observations

When can arm 85 (tag 0xdb) change the keys checked on later actions?
The dispatch tables for 0x2bda7c0, 0x2bdbaa0 and 0x55f99b0 select
0x2c149b0, 0x2cfe960 and 0x58c3680. The first wrapper calls the second
at 0x2c14c8c. The two bodies use the 20-byte address at payload +0x28
(action +0x30). Exchange +0x40a0 is a tagged link store. The high-bit-only
sentinel selects a tree with a root at +8. Leaf keys start at +8, length
at +0xe6, values at +0xe8 with stride 21. Other cases search the ring
with stride 41. Lookups reach 0x35bdc20 and 0x4559130.

The link must have tag 1. The 16+4 byte comparisons cover the entire
peer and use the original caller. Missing, reversed or mismatched links
return action 15, error 0x16f, with the exact 40-byte reason in verify.py.
A valid link leaves the link store intact and adds the submitted address
to the set at exchange +0xb78. Repeating the request succeeds without a
second insert. In the wrapper, subsequent restricted principal and alias
lookups both yield 0x120 before the later shared checks.

## Implementation and verification

`src/action-dispatch/src/{accounts,selection}.rs` use a set of additions
alongside the immutable initial restriction set. This preserves the
borrowed admission snapshot and makes insertions visible on the next call.
`tests/handler_admission.rs` compares the 301 rows of cases.tsv and also
runs link requests, confirmation, repeated disabling, both admission keys
and the cancellation exception in sequence.

Run from the repository root with Python 3.14 and Capstone 5.0.7.

```
python3 -B research/work-items/RE-010-node115-disable-trader/verify.py
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
```

The verifier pins 12 full FDEs, the three dispatch entries and linked
slots, and replays six combinations per input. It checks both layouts,
every tag byte, absent links, each peer byte and empty/occupied sets.
Ten immediate mutations must change results or trigger validation.
See records.json and replay.log for instruction coverage and controls.
The wrapper fixtures supply override and successful unrelated shared checks.
Allocation, memcmp and memmove are modeled. Tree insertions only exercise
small leaves without splits. The router bodies are bound statically.
No whole-handler byte identity, live node behavior or closure gate is claimed.

validation.log contains filtered offline Cargo output for rustc 1.95.0.
The initial exchange build saw four argument type mismatches in trading.rs
during a concurrent placement change. The subsequent run passed without
changes to that code here. The e2e tests use the local reconstruction.
