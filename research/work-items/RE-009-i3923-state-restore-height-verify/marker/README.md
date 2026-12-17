# RE-009 #3923 ABCI checkpoint marker diagnostics

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on f5f3b9ca156c1a159a925c81c68bdb23abcba802 plus this change.

## Evidence

Change types: non-ui

Proof of change: Previously ../rmp-detail/probe.rs supplied symbolic
Marker(0,17). The new checkpoint_detail in src/node115-abci/src/state/restore.rs
yields wrong msgpack marker FixPos(17) for the same header. The raw hook
remains available for tracing and external handles.

Runtime logs: offline.log contains GNU objdump 2.42 ELF VA disassembly,
jump bytes and tag | payload | static writes | Rust detail. The tag 2
branch at 0x5c3eeb9 increments the record pointer before taking its
address for 0x5c3e4f0 (see ../rmp-detail/offline.log). The complete
0x5c3e4f0..0x5c3eab6 FDE indexes 225 signed offsets at 0x943edc.
188 point to ud2. 32 names ignore the payload. Four paths call
0x5c3ec00 and FixNeg calls 0x5c3eac0. The latter forms a magnitude
by arithmetic shift, xor and subtraction, passing sign via setns.
The RE-016 evaluator follows normal mode dispatch and successful
writer calls. Decimal helpers use inferred signed/unsigned stubs.
No captured execution. Values outside the table have no observed
guard. Rejecting these and holes is an offline safety decision.

Test results: From repository root with existing Cargo.lock and versions
in log, 106 debug tests and 14 release restore tests passed.
make doctor ran and make verify catalogue-check passed on base.

    P=research/work-items/RE-009-i3923-state-restore-height-verify/marker
    python3 $P/replay.py >work/mab-marker.log
    cmp $P/offline.log work/mab-marker.log
    (cd $P && sha256sum -c MANIFEST.sha256)
    cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml
    cargo +1.95.0 test --locked --offline --release --test state_restore_verify --manifest-path src/node115-abci/Cargo.toml

Both builds matched 1344/1344 including all payloads for five variants
and both extremes for the others. 219 invalid tags rejected per build.
Changing Map32 length, payload increment and common name length changed
2, 1275 and 768 outputs respectively. No wire decoding, writer failure,
alternate formatting or full restore claim. No masks or gate change.
Next compare the three compiled formatter bodies and outgoing references.
