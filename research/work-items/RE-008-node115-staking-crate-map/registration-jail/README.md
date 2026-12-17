# RE-008 #3928 staking | Registration jail and subsequent protected rotation

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base b7503f8248397e5d06c5c447b2a56a62db06e561 plus this diff.

## Evidence

Change types: non-ui
Proof of change: before.log runs both new tests on the base with only the
forwarding method and extra argument added. Both missed signer insertion.
Runtime logs: offline.log records ELF VAs, FDEs, target bytes, call slots
and offline synthetic tests with versions. No captured execution.
Test results: 60/60 passed in suite.log. Reversing just the registration
branch fails both new tests in control.log.

## Reproduce from repository root

    q=research/work-items/RE-008-node115-staking-crate-map/registration-jail
    bash "$q/replay.sh"
    bash "$q/control.sh"
    cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml

## Observations and independent Rust interpretation

At 0x2c77a08 the caller copies the action, then passes the result as r9
via slot 0x64e7f10. The copy preserves +60 at 0x2cd856d/0x2cd859b
separately from +50 and +58 (offsets hex). The count check at 0x3c3d5d3
reaches 0x3c3d83f, saving +60 at stack +20. Profile validation and active
registration must both yield 0x1a2. The validated signer at stack +260
plus +3c is copied as 16+4 bytes to +2c0 before 0x3c3d96f inserts the profile.
The compact time map insertion at 0x3c3ee59 joins the flag test at 0x3c3f01e.
Zero passes that signer and a zero deadline discriminator to 0x3c35a10.
Both paths return success at 0x3c3e780.

validator_lifecycle.rs shares the guard and jail set with profile-ip-jail
(see that packet for owner resolution and protected-signer for the guard).
Two protected owners with signers differing only in the final byte exercise
both flag values. The first jail suppresses the second jail and causes
a subsequent second-owner rotation to fail with 0x155. Duplicate rejection
preserves all state. An unprotected owner still enters the jail set.

Assume valid unique profiles and supplied chain protection keys. The old API
keeps skip=true. Wire defaults, time row initialization semantics, allocator
paths and compiled comparisons remain open. No normalization or gate claim.
Next trace the +0xc field initialized from 0xf6401a at 0x3c3d9c0 against
the cooldown read at 0x3c3eb24.
