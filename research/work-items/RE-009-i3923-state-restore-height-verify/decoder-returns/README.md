# RE-009 #3923 ABCI checkpoint decoder returns

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 8f3596f6c6a6dc6d6c2146b297b752da02dce5f2.

## Evidence

Change types: non-ui

Proof of change: Previously RestoreRuntime supplied a finished Result. Now
src/node115-abci/src/state/restore.rs classifies the returned record before
taking ownership of a decoded object. The mock in tests/state_restore_verify.rs
supplies opaque handles and checks the error path and original name.

Runtime logs: offline.log records ELF VA bytes within loader FDE
0x422e410..0x422e72c (caller 0x3c13536), actual FDE bounds for its decoder
and conversion callees, then input | static target | Rust. At 0x422e6af
only byte zero equal to 9 selects word one. Otherwise both 16-byte halves
reach 0x422eac0. At 0x422e636 only full RAX equal to one sends RDX to
0x422ebf0. Other values forward RDX unchanged. Error conversion precedes
buffer disposal. Handles stand for ownership, with no native pointer access.
Unusual discriminator values test branch width only, without assuming
that actual decoders produce them or that unused padding is initialized.

Test results: Run from repository root, GNU objdump 2.42, Python and Rust
versions in log, existing ABCI Cargo.lock.

    d=research/work-items/RE-009-i3923-state-restore-height-verify/decoder-returns
    python3 "$d/replay.py" > work/decoder-returns.log
    diff -u "$d/offline.log" work/decoder-returns.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml
    cargo +1.95.0 test --release --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_restore_verify
    make verify catalogue-check

103 debug and 11 release restore tests passed. Both opt levels matched
264/264 RE-016 static evaluator rows with stub decoder and conversion calls.
Changing the tag, fallback status, success offset and second error load
changed 3, 2, 2 and 255 rows respectively. No captured execution,
compiled comparison, masks, registration or gate. Decoder bodies and
error rendering remain external. Next resolve the error formatter arguments
and payload cleanup at 0x422eac0 and 0x422ebf0.
