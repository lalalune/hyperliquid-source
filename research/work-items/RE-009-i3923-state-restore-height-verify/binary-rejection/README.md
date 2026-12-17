# RE-009 #3923 ABCI binary checkpoint rejection

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 79648d86f335981a5ee2f938c6cb4c01078eadef. MIT implementation in
src/node115-abci/src/state/restore.rs with tests/state_restore_verify.rs.

## Evidence

Change types: non-ui

Proof of change: Base read_prefix stopped at Binary. For c40021 the
new binary_rejection method reports length zero against AbciStateDe.
For c403ff008021 it reports integer 255 against Exchange. In both
cases 21 remains unread. ELF VA 0x3267241 passes start/end/count zero
to 0x2f909a0. Empty goes to 0x2f7fe90 with RSI zero. Otherwise
0x3b926b0 takes SIL as unsigned and sets variant 1. Both construct
tag 6 through 0x3046740. The tag 9 branch is unreachable from that
byte visitor. 0x3267246 returns directly with no trailing check here.

Runtime logs: offline.log includes FDEs, GNU disassembly, relocation
targets and formatter literals. RE-016 static interpretation starts
at 0x3266520 with a fresh decoder. Rows show hex input | template,
expected vtable and value | target projection | Rust. Compare consumed,
header width (derived from marker), body length, tag and message hex.
Text is modeled from target data and decimal values. Formatter 0x141e3a0
is intercepted with a sentinel allocation triple checked on return.
Rust checks its own capacity, handle and length. Initial template
offsets included length bytes and were corrected before comparison.
No allocator, formatter execution, panic or full restore equivalence.
No captured execution, compiled comparison, masks, window or gate.

Test results: From root using versions logged and existing ABCI lock

    P=research/work-items/RE-009-i3923-state-restore-height-verify
    python3 $P/binary-rejection/replay.py >work/binary-check
    cmp work/binary-check $P/binary-rejection/offline.log
    python3 $P/string-rejection/replay.py >work/strcheck
    cmp work/strcheck $P/string-rejection/offline.log
    cd src/node115-abci
    cargo +1.95.0 test --offline --locked
    cargo +1.95.0 test --offline --locked --release --test state_restore_verify

777/777 at both opt levels across bin8/16/32 including every first
byte. Branch inversion changed 777 rows and changing SIL to DIL
changed 771. Widening the load changed zero because SIL is narrowed
again. A sign-extension mutant was unsupported by the interpreter
(opcode 0xfbe), excluded. String log unchanged. Debug passed 127,
one ignored. Release restore passed 23. Next trace scalar rejections
and integrate with the prefix reader.
