# RE-009 #3923 ABCI top-level checkpoint string rejection

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 9385220b13977eaab34dd3332ace13cfad1e284b. Independent MIT Rust
in src/node115-abci/src/state/restore.rs and tests/state_restore_verify.rs.

## Evidence

Change types: non-ui

Proof of change: The base stopped at Str(bytes). Calling string_rejection
on that prefix now distinguishes a valid string at the root (owned type
error) from malformed or incomplete UTF-8 (inline tag 7). For a161 the
message is 'invalid type: string "a", expected struct AbciStateDe'.
For a1ff the reason is one invalid byte at index zero. Non-string prefixes
return None. This is specific to the visitor reached from 0x422e6aa.

Runtime logs: offline.log contains ELF VA ranges, FDEs, relocated slots,
instructions and data. RE-016 static interpretation from 0x3266520
follows the actual 0x3267467 call via 0x64dfca8 into 0x16815e0. Success
calls 0x3bc1ab0 with the validated span, creating unexpected variant 5.
Failure calls 0x3b9aac0 with the original span and variant 6. Both use
0x3046740 to return tag 6. Only the latter result is replaced at
0x3267579 with tag 7, valid prefix length and optional invalid sequence
length. 0x30273d0 drops the discarded diagnostic. Rust skips constructing
that temporary and stores only escaping text via a caller-provided handle.

Each row gives input hex | target consumed, unexpected variant, offset,
length, frees, tag, first, second | comparison projection | Rust.
Projection retains consumed, offset, length, tag and initialized UTF-8
fields. Inactive bytes including the count for None are ignored. The
formatter 0x141e3a0 is stubbed with a sentinel allocation triple checked
on tag 6, and release 0x635de30 checks its handle, size and flags.
The Rust probe checks local capacity and length independently.
Text hex is a separate model using template bytes, the expected-type
vtable, variant dispatch and inferred Rust Debug quoting (0x1689750
opens with a quote). Python printability is limited to this fixture set.
Full formatter, allocator, panic paths and Unicode-version parity remain
open. No captured execution, byte comparison, masks, registration or gate.

Test results: From root with versions in offline.log and ABCI lockfile

    P=research/work-items/RE-009-i3923-state-restore-height-verify/string-rejection
    python3 $P/replay.py >work/string-check
    cmp work/string-check $P/offline.log
    (cd $P && sha256sum -c MANIFEST.sha256)
    cd src/node115-abci
    cargo +1.95.0 test --offline --locked
    cargo +1.95.0 test --offline --locked --release --test state_restore_verify

480 matches at each of opt 0 and 3 including all single bytes, truncated
sequences, overlong forms, surrogate and maximum scalar boundaries, four
marker forms and trailing bytes. Flipping a bit in each of three
continuation limits and the output tag changed 4, 8, 12 and 304 rows.
124 debug tests passed, one ignored. Release restore passed 22.
Next trace the binary sequence visitor at 0x2f909a0 and its trailing checks.
