# RE-007 #3920: upper closure name iterator

Component allocation: dex-registry; dependency credit: rust-core. Sole target:
Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `2508a081da`. Independently authored MIT Rust layout projection.

## Bounded question and evidence

The scope-split packet lists `0x3d2a6b0` as an unregistered dependency reached
only from the deploy-check FDE `0x3c48b40`. Does a source-built iterator recover
its full body, and does its masked operand identify the right comparison helper?
The initial live registry overlap check found zero intersections; the replay
requires exactly one interval, tagged rust-core. No lower-half code is changed.

Actual FDE `0x3d2a6b0..0x3d2a72a` is 122 bytes. The iterator stores current/end
pointers at +0/+8. Each row is 0x158 bytes; name pointer/length are at +0x38/+0x40.
Length mismatch skips the byte comparison. Equal length invokes bcmp; zero
means match. On match the iterator advances past the matching row; on exhaustion
it advances to end. Empty input returns false without updating the iterator.
These are observations from the retained target disassembly, not recovered
source names or full row types.

The caller instruction at `0x3c48f04` is decoded from the start of its enclosing
FDE and calls this exact start. The verifier pins the caller's full body hash.
The sole compiler RELA is offset 35, R_X86_64_GOTPCREL, addend -4, symbol bcmp.
The target operand resolves to `.got` slot `0x64df9f8`; `.rela.dyn` binds that
slot via R_X86_64_GLOB_DAT to the exact dynamic symbol `bcmp`, addend zero.
No code or address operand is transplanted into the source body.

## Implementation and comparison

`probe/src/lib.rs` uses slice::Iter::any and slice equality over a repr(C) row
projection. Prefix and suffix fields are opaque padding, not a reconstruction
of their types. The static lifetime in the projection is a test convenience.
Two independent clean Cargo builds use Rust 1.95.0, opt-level 3, codegen-units 1,
`RUSTFLAGS=-Csave-temps`, `--offline --locked`. The unlinked object function
sections agree byte-for-byte; `body.bin` retains that section with its zero
relocation field. Target comparison is 118/122 bytes raw-equal and 118/118
outside the four-byte relocation. No fully raw-equal window is claimed.

All 122 single-byte mutations are rejected. An alternate GOT destination still
passes a mask-only comparison and is rejected by the binding check. Four Rust
tests cover empty/exhausted input, length and content mismatches, embedded NUL,
empty names, duplicate matches and the remaining iterator suffix, plus layout.

This registers one dependency window, not first-party dex-registry bytes.
The external bcmp implementation, full row layout, caller semantics, indirect
closure, data/vtable identity and whole-component denominator remain open.
All acceptance gates and `total_function_windows` remain unchanged. No captured
binary was executed. Next: recover the other unresolved deploy-check helpers
without assigning their dependency bytes to the registry implementation.

## Reproduce and checks

From the repository root:

```sh
python3 research/work-items/RE-007-i3920-dex-registry-upper-name-scan/verify.py
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-007-i3920-dex-registry-upper-name-scan/probe/Cargo.toml
```

Change types: non-ui

Proof of change: Previously unregistered full upper-half FDE now reproduces
from committed Rust with its exact import binding. `records.json` preserves
raw mismatch offsets, comparison totals and the pinned caller.

Runtime logs: `offline.log` holds the two-build replay, 123 negative controls,
post-registration overlap check and four passing Rust tests. `checks.log`
records repository checks separately.

Test results: packet replay and four Rust tests PASS; make doctor, reproduce,
catalogue and catalogue-check PASS. Baseline and post-change make verify both
FAIL at the pre-existing metadata-content-gate repository-test.log.gz manifest
mismatch. Imported artifacts and source pins authenticate successfully. Full
make test was stopped before rebasing after the baseline verification/push
blocker; its last started file is recorded in checks.log. No full-suite pass
is claimed.
