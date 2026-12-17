# RE-008 #3928 staking | Repeated full profile submissions

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 40133f76e0c0284e43023c292337ba92409ffc7c plus this diff.

## Evidence

Change types: non-ui
Proof of change: before.log shows an unexpected success one nanosecond early
on the base with only tests/supplied_cooldown.rs added. The same request now
fails with 0x135. At equality the global check can still fail with 0x136.
Runtime logs: offline.log has static ELF VAs, bytes, FDEs, relocations and
the independent Rust test. No captured process ran.
Test results: suite.log records 54 passing tests. control.log shows the
inclusive local comparison mutant returning 309 instead of 310.

From repository root with the logged tool versions and existing lockfile

    p=research/work-items/RE-008-node115-staking-crate-map/supplied-cooldown
    bash "$p/replay.sh"
    bash "$p/control.sh"
    cargo test --locked --offline --manifest-path src/node115-staking/Cargo.toml

The caller at 0x2c77a3c reaches 0x3c3d480 via 0x64e7f10. Action bytes +48/+4e
select four and twenty bytes respectively at 0x3c3e79f/0x3c3e7d7 (inferred
IP and signer). After validation, signer equality jumps to 0x3c3e970,
which ORs both presence bits and branches to 0x3c3eb24 on either.
Calls via 0x64e7e88 use durations at +348 then +340. Signed day and unsigned
subfields compare strictly, returning 135 then 136 on early submissions.
0x3c3ec32 writes the current 12 bytes to row +c and state +350 before
profile insertion. Equal signers skip retirement at 0x3c3ea31. Offsets and
tags above are hexadecimal. The test compares the entire state on success
and failure, including both timestamps and retirement sets.

Only the full-input semantic path in validator_lifecycle.rs is claimed.
Assume a present cooldown row and initialized global clock. Missing rows,
duration conversion, the conditional 0x3c35a10 call and binary layout remain
open. No compiled comparison, masks, helper closure or gate. Next verify
omitted inputs and the path skipping both clocks.
