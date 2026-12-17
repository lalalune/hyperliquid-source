# RE-009 #3923 ABCI checkpoint payload reads

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 7866cffb90d4575e315bbed634beef16c34b4cb6.

## Evidence

Change types: non-ui

Proof of change: read_prefix previously deferred every string and binary
marker. It now returns a borrowed byte slice with the cursor past the
body. For da000201 it consumes three bytes, leaves 01 and produces
[1,0x2500000003] for the existing inline data EOF formatter. For da01 it
consumes both bytes and produces [1,0x64622f0] instead. Padding is zeroed
in Rust and excluded from observations.

Runtime logs: offline.log records ELF VA bytes, FDE and caller at
0x422e6aa. RE-016 static interpretation starts at 0x3266520 with
argument zero and fresh marker state. The binary visitor call at
0x3267241 receives start, end and zero via RSI. String dispatch at
0x3267467 receives RSI pointer and RDX length. The probe compares
offset, bytes and both cursor fields up to these calls or the native
error return. No UTF-8 assumption. Validation, visitor semantics,
cached dispatch and state materialization remain outside this result.
Next trace the validation result branches at 0x326746d.

Input hex | target consumed and result | Rust. 229 matches per
optimization level cover every fixstr width, six length forms, partial
lengths, short and exact bodies and trailing data. Mutating inline
error bits, fixstr mask and two rotates changed 85, 48, 6 and 6 rows.
The earlier container-prefix replay reproduced byte-for-byte with
python3 $P/../container-prefix/replay.py and cmp against its offline.log.
Corrected that packet's debug subtotal to exclude the 19 release tests.
Concurrent compact exchange and maintenance changes add three debug
tests between the two working bases.

Test results: From root on Linux x86-64 using the existing ABCI lock.
Tool versions and target digest are recorded in offline.log.

    P=research/work-items/RE-009-i3923-state-restore-height-verify/payload-prefix
    python3 $P/replay.py >work/ab-recheck
    cmp work/ab-recheck $P/offline.log
    (cd $P && sha256sum -c MANIFEST.sha256)
    cd src/node115-abci
    cargo +1.95.0 test --offline --locked
    cargo +1.95.0 test --offline --locked --release --test state_restore_verify

Debug 120 passed, one ignored. Release restore 20 passed.
Static interpretation only. No captured execution, compiled byte comparison,
normalization, window registration or full gate claim. Implementation MIT
in src/node115-abci/src/state/restore.rs with state_restore_verify.rs tests.
