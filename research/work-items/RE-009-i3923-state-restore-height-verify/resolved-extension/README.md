# RE-009 #3923 · Which name selects the ABCI checkpoint reader?

Component abci, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 92b09e8ee54b313021d28f5bd7b51dc036225755.

Change types: non-ui

Proof of change: The single opaque decoder callback previously decided
everything after tag resolution. src/node115-abci/src/state/restore.rs
now validates, requests resolution with the leading slash bit and selects
the format itself. The sole in-tree RestoreRuntime in tests/state_restore_verify.rs
uses a different resolved suffix from the original loader input.

Runtime logs: offline.log contains static ELF VA disassembly, boundary
vectors and Rust results. In the 0x422e410..0x422e72c FDE called from
0x3c13536, the byte at rsp+0x68 must equal 9. The reverse scan rejects
an initial dot and compares the final suffix to 0x7c95c0 via 0x159fca0
(FDE ends 0x159fde1). Both load sites use rsp+0x10/+0x18, not the span
at +0x70/+0x78. See RE-016-path-loader-115/calls.tsv for resolved slots.
The full span rule permits d/.rmp when supplied as one resolver output.

Test results: From repo root with GNU objdump 2.42, Python and Rust versions
in the log, run

    d=research/work-items/RE-009-i3923-state-restore-height-verify/resolved-extension
    python3 "$d/replay.py" > work/route.log
    diff -u "$d/offline.log" work/route.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_restore_verify

Eight integration tests passed. At each optimization level 538/538 load
choices matched static instruction evaluation using the existing RE-016
interpreter and stubbed helpers, including 113 Rmp. Three single-bit
changes to tag, separator and length changed 10, 5 and 6 of 26 directed
cases respectively. No captured execution or compiled byte comparison.
Validity and resolution internals, native ownership and decoder bodies
remain open. No registration or gate. Next isolate the buffer and decoder
initialization for each reader.
