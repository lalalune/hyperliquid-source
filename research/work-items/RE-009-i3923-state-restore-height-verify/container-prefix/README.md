# RE-009 #3923 ABCI checkpoint container prefixes

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 45e07cc141a856fe6a2bf4e61c87fcb41e33d508.

## Evidence

Change types: non-ui

Proof of change: Previously decode_loaded handed both spans to an opaque
callback. Its DecoderInput can now read fixed and big-endian container
counts and produce DecoderError directly. For dd010203 it drains all four
bytes and returns tag 1 with 0x64622f0. Empty input gives tag 0 with that
same descriptor. Reserved c1 writes 02 c1. Unwritten padding is modeled
as zero. Deferred preserves unsupported inputs as a library convention.

Runtime logs: offline.log shows ELF VAs and bytes, including caller
0x422e6aa and the decoder FDE. The RE-016 interpreter starts at
0x3266520 with the fresh loader state, follows 0x70087c dispatch or
fixed-width branches and checks both spans. Success stops at 0x3266675
(EDX map) or 0x3266e3a (EBP array) before depth handling. Errors run to
return. Compare input hex | target consumed and result | Rust. The
descriptor resolves to 27 bytes at 0x7930c4. All 70 rows matched at
each optimization level. Flips in the descriptor displacement, map mask,
rotate count and error tag altered 13, 8, 4 and 12 cases respectively.
Nested visitors, cached markers and non-container payloads remain open.
Next check short string and binary bodies against short length fields.

Test results: From root on Linux x86-64 using the existing ABCI lock.
Tool versions and target digest are recorded in offline.log.

    P=research/work-items/RE-009-i3923-state-restore-height-verify/container-prefix
    python3 $P/replay.py >work/ab-recheck
    cmp work/ab-recheck $P/offline.log
    (cd $P && sha256sum -c MANIFEST.sha256)
    cd src/node115-abci
    cargo +1.95.0 test --offline --locked
    cargo +1.95.0 test --offline --locked --release --test state_restore_verify

Debug 135 passed, one ignored. Release restore 19 passed.
Static interpretation only. No captured execution, compiled byte comparison,
normalization, window registration or full gate claim. Implementation MIT
in src/node115-abci/src/state/restore.rs with state_restore_verify.rs tests.
