# RE-009 #3923 ABCI OS messages during checkpoint replay

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Working revision 35e6cde067fc0980f481c0f54df9361676d2a7ec.

## Evidence

Change types: non-ui

Proof of change: For [1,0x80000000fffffffe,0,0] checkpoint_detail
previously passed the entire word to the external renderer. The new
checkpoint_detail_with_os in src/node115-abci/src/state/restore.rs
accepts a message provider, extracts i32::MIN and supplies a zeroed
128-byte buffer. The test injects status 22 and x ff 00 ignored.
It checks lossy replacement, termination and signed decimal suffix.
The existing renderer remains the fallback for other records.

Runtime logs: offline.log includes FDEs and GNU objdump 2.42 Intel
disassembly with ELF VAs. As in ../io-kind, both stage prefixes
lead to 0x5c3ed30 and through 0x64df4b0 to 0x5ca84b0. Slot two
at 0x948ca0 reaches 0x5ca84fc. readelf -rW identifies the external
__xpg_strerror_r and strlen slots. The sign branch at 0x5ca854f
reaches 0x5ca86e0 on negative status. We stop there and return
None as a safe fixture policy. Unterminated buffers are separately
guarded in Rust. Neither guard asserts native recovery.

The static trace models the libc responses, lossy conversion at
0x141ca00, allocation, memcpy, release and formatting. It checks
the actual argument pairs at 0x5ca86b1 against the String adapter,
signed dword formatter and template at 0x43d45c. See the registered
alloc and core candidates for 0x141ca00 and 0x1688c00. Rows give
stage, word, status, bytes, interpreted result and independent Rust.
Empty output marks the negative branch.

Test results: From repository root, existing Cargo.lock and versions in log.

    P=research/work-items/RE-009-i3923-state-restore-height-verify/os-message
    python3 $P/replay.py >work/io-check
    cmp work/io-check $P/offline.log
    (cd $P && sha256sum -c MANIFEST.sha256)
    python3 $P/../io-kind/replay.py >work/kind-reg
    cmp work/kind-reg $P/../io-kind/offline.log
    cd src/node115-abci
    cargo +1.95.0 test --locked --offline
    cargo +1.95.0 test --locked --offline --release --test state_restore_verify

113 debug and 16 release restore passed. Both probes match 100
message rows and 20 negative guards. Shift, buffer length and sign
mutations disturb 96, 120 and 120 cases. Prior replay unchanged.
make verify passed. make catalogue-check reports stale shared README.md.
No captured execution, byte masks, new registrations or gate request.
Host locale, allocation failures and unwinds remain outside this check.
Next trace static and custom I/O handles through the display vtable.
