# RE-010 #3924 · Account preparation for central Withdraw3

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `fabd0b7d7edc9c54be2361f76d7bcb7dabcf2b69`.
This resolves the central caller's part of the account-preparation gap in
[RE-011](../../RE-011-node115-withdraw3/README.md). The earlier evidence
and its separate inner checks remain unchanged.

## Why this path uses the vault preparation code

At `0x2bda82d`, subtracting 0x86 from 0xb6 selects slot 48 of the table
at `0x609f00`. The arm adds 8 to the action pointer and calls `0x2c1e440`.
The effective key at stack +0x20 goes to the two shared checks. Only after
both return 0x1a2 does `0x2c1e755..0x2c1e77d` copy the **original** 20
bytes from r12 and pass that copy and the saved payload to `0x246cd10`.

That caller stores zero at stack +0x18, subtracts 8, forms r9 at the new
stack +0x20, clears ecx and r8d and calls `0x2c3bd50`. This fixes both
the descriptor and DEX index at zero. At `0x2c3bd91` the projected user
class comes from row +0x3c. Class 4 bypasses preparation with bit 0 of
+0x7b8 set. Other classes bypass it with bit 0 of +0x7b9 set or class
below 2. For class 2 the descriptor check at `0x2c3bf35` always takes
the direct path here. The alternative at `0x2c3bf37` and its third inner
call at `0x2c3c035` are outside this caller's domain.

For the wrapped path, `0x239e390` runs both windows and admits either
success. If both fail, 0x186 returns before the DEX read. Only success
increments the two accepted counts. The wrapper reads DEX zero's +0x58
token, calls `0x2a88af0` with mode 1 and the class-four bit, then calls
`0x2c3edb0`. Restoration branches on class, independently of the saved
result at stack +0x120. Class 4 calls `0x2a88380`. The other arm calls
`0x2a83ef0` and drops an ordinary failure at `0x2c3c1b0`. Both copy back
the saved result. The direct path at `0x2c3bee4` skips restoration.

[Static output](static.log) includes the complete comparison with the
[arm 44](../../RE-010-node115-vault-dispatch/README.md) wrapper at
`0x2c39ab0`. Each FDE covers 1,374 bytes and decodes to 267 instructions.
All 28 differing encodings are listed with raw bytes. Only the trailing
four bytes of a direct call or RIP-relative operand may differ. Resolved
targets must agree, except for the three calls to `0x2c3f5e0` in arm 44
versus `0x2c3edb0` in arm 48. The byte checks support reuse of the
[existing account route](../README.md) with this caller's inputs.

## Integration and limits

In `src/action-dispatch/src/selection.rs`, `Admission::handle` applies the
existing windows to the original key and returns a borrowed payload for
direct requests. Resume a `PrepareWithdraw3` request once with the same
state via `Admission::resume_account` in `account_preparation.rs`. Its
callback receives the unchanged borrowed payload between preparation and
restoration. It owns the inner operation. The tests use controlled returns
and account rows. They do not execute the ELF. The direct hl-node adapter,
wire decoding, fee application, bridge settlement and other callers remain
separate. An absent projected class raises InvalidReference(0x3c) and an
absent root in the preparation book raises MissingDexRoot. These signal
incomplete inputs in Rust. The native missing-root path calls through
`0x64df6a0` and ends in ud2, with no normal withdrawal error inferred.

## Offline replay

Use Python 3.14.10, Capstone 5.0.7 and the pinned Rust toolchain from the
repository root with the local dependency cache.

```sh
p=research/work-items/RE-010-node115-account-preparation/withdraw3
python3 -B "$p/verify.py" | diff -u "$p/static.log" -
export CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_BUILD_JOBS=2
m=src/action-dispatch/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path "$m" --lib account_preparation -- --test-threads=1
cargo +1.95.0 test --offline --locked --manifest-path "$m" --no-fail-fast
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The static checks reject seven single-bit mutations in detached instruction
buffers. [Offline test output](tests.log) retains the original two failures,
three passing cases, both isolated source controls, the restored account
tests and the 304-test crate summaries. Dependency build chatter is omitted.
For the baseline, apply just the new `account_preparation/tests.rs` hunk to
the source base. For the two controls, change only arm 48 from original to
effective in the window check, or propagate the callback error with `?`
before restoration. Each independently fails one regression. No component
completion, executable parity or runtime result follows from these checks.
