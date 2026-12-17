# RE-009 #3923 ABCI unsigned checkpoint field indices

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Source base b49621cc0f5a86a36ce655fa24d14a15ff892548. Independent MIT Rust
in src/node115-abci/src/state/restore.rs and tests/state_restore_verify.rs.

## Evidence

Change types: non-ui

Proof of change: 810021 previously returned DeferredKey at offset 1.
Now seek_exchange reaches the Exchange call at offset 2 with zero pairs
remaining. Positive fixints and cc..cf use field index zero. Nonzero
indices consume their ignored value and resume the loop. Short index
payloads drain with tag 1 and descriptor 0x64622f0.

Runtime logs: offline.log includes FDE limits, raw VA slices, jump data
and depth | hex | target | Rust. Loader 0x422e6aa calls 0x3266520.
0x32667a7 via 0x64e4228 resolves to 0x33e4c40. The helper tests the
whole width for zero and the caller checks tag 9 then byte 1 before
0x31d5e50 or the call at 0x3266b02. Static RE-016 interpretation with
the sibling seek-exchange probe and checked missing-field format stub.
Compare active errors or dispatch and count, cursor and depth. No
captured execution or allocator identity claim.

Test results: From repository root using logged tools and crate lock

    P=research/work-items/RE-009-i3923-state-restore-height-verify/unsigned-keys
    python3 $P/replay.py >work/unsigned-keys.log
    cmp work/unsigned-keys.log $P/offline.log
    cd src/node115-abci
    cargo +1.95.0 test --offline --locked
    cargo +1.95.0 test --offline --locked --release --test state_restore_verify

142 debug passed, one ignored, 27 release passed. 1566/1566 at both
opt levels including every positive fixint, every one-bit value, zero,
maxima and all truncated widths. Four comparison immediate flips changed
1536, 12, 12 and 12 cases. No compiled byte comparison, masks, window
registration or gate. Signed keys and Exchange decoding remain open.
Next inspect container-key errors before any child is consumed.
