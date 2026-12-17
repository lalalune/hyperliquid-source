# RE-009 #3923 · Ordered ABCI restore writes

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5c03735e278e53d954361ab5686127631f058399. Component abci.
Does the library enforce the state transition after successful height verification?

## Evidence

Change types: non-ui

Proof of change: On the base all four restore tests passed even though the only
RestoreRuntime implementation performed all nine writes itself in the test.
The library in src/node115-abci/src/state/restore.rs now owns the writes and
the four call boundaries. The test in tests/state_restore_verify.rs supplies
the projected fields and checks intermediate state at the boundaries. This
changes the Rust trait contract. The only in-tree implementor was migrated.

Runtime logs: offline.log contains raw Capstone output and Rust snapshots.
ELF VA 0x3c128dd..0x3c12978 is the success edge after the mismatch branch
at 0x3c128d7 in FDE 0x1243300. The .text file offset is VA minus 0x1000.
The parent packet identifies the loader and assertion edges. Two direct calls
and two readelf RELATIVE destinations are checked with their state offsets.
INC leaves ZF set on wrap, selecting all ones. The second +0x30 read follows
both +0xd88 calls. Two 16-bit zeros and a byte 2 follow the +0x40c0 call.
Field names are local inferences.

Test results: From the repository root with the existing #115 FDE index,
run the commands below. The locked crate uses its existing Cargo.lock.
The replay checks all nine stores on five synthetic inputs in each profile
and rejects a stale second value and a wrapping counter. Both profiles passed
all five tests including mismatch, lookup, load and unwind paths.

    p=research/work-items/RE-009-i3923-state-restore-height-verify/ordered-resets
    python3 "$p/replay.py" > work/ordered-resets.log
    diff -u "$p/offline.log" work/ordered-resets.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

The static evaluator handles only this straight-line range. The injected
17 to 23 change tests reload sensitivity and makes no claim about writes by
the real helpers. No captured execution, native memory layout, compiled
identity, masks, new window or gate credit. Next trace the loader handoff
and constrain its context and selector before invoking the restore path.
