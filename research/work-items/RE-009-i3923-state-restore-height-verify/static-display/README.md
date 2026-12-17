# RE-009 #3923 ABCI static checkpoint messages

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base e2f1c52df58a700702251dae6ee0923c9f9df46b. MIT Rust in
src/node115-abci/src/state/restore.rs.

## Evidence

Change types: non-ui

Proof of change: checkpoint_detail previously exposed only Io(0x64c2ef0)
to a caller for this example. RmpArgument::borrowed_text now resolves
the relocated header to "failed to fill whole buffer" for either stage.
A direct Text argument uses its existing handle and length. Missing
bytes or invalid UTF-8 return None as offline fixture guards.

Runtime logs: offline.log records focused ELF VA bytes, FDE bounds,
relocated pointers, length and raw payload plus expected and Rust lines.
The two formatter xrefs in 0x5c3ee57 and 0x5c3ef59 supply the shim
0x5c3ed30 via the surrounding Rmp formatting machinery (../rmp-detail).
Static interpretation begins at the shim and crosses 0x64df4b0,
0x948ca0 slot zero and 0x64df720. With default flags the pad helper
0x167fa70 tail-dispatches to writer slot +24. We check receiver,
pointer and length at that boundary. Prefix substitution is modeled.
The seven ELF descriptors are fixtures, with no claim that a particular
producer supplies them during replay.

Test results: Run from repository root with existing lock and GNU
objdump 2.42. Python and Rust versions are in the log.

    P=research/work-items/RE-009-i3923-state-restore-height-verify/static-display
    python3 $P/replay.py >work/ab-recheck
    cmp work/ab-recheck $P/offline.log
    (cd $P && sha256sum -c MANIFEST.sha256)
    cd src/node115-abci
    cargo +1.95.0 test --offline --locked
    cargo +1.95.0 test --offline --locked --release --test state_restore_verify

Both opt levels matched 14/14. Length and source-register mutations
changed sink arguments. Debug 114 passed, release restore 17 passed.
make catalogue-check reported stale shared README.md before edits.
No captured execution, masks, compiled match or gate claim. Non-default
formatting and sink failure remain open. Next resolve tagged custom
display slot and join the fixture paths.
