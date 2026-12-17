# RE-009 #3910 storage | Snapshot consumer result transfer

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 536c26091d952b83c2b5d382faa528bc10779590. Independent MIT Rust in
src/node115-snapshot-selectors/lib.rs with existing Cargo.lock.

## Reproduce

From repository root with Python 3, Capstone 5.0.7 and rustc 1.95.0

    d=research/work-items/RE-009-node115-explicit-snapshot-singleton
    python3 $d/consumer-join/verify.py
    python3 $d/parser-continuation/verify.py
    python3 $d/wrapper-admission/replay.py
    for mode in '' --release; do cargo test --locked --offline $mode --manifest-path src/node115-snapshot-selectors/Cargo.toml; done

offline-log.txt captures the first run including source hash. regression.txt
retains test summaries and comparison digests for the other runs. Replaying
on later library revisions can change build hashes.

## Evidence

instructions.txt records ELF VAs, raw bytes and operands. The existing
snapshot_selection_static analysis verifies seven FDEs and their hashes.
Wrappers 0x273bb10 and 0x273bd20 load bytes 24 and 25 into the worker's
EDX and ECX and push the callback before two more arguments. Six saved
registers, the return address and 0x2a8-byte frame place it at rsp+0x2f0.
Worker entries 0x22b6490/0x22b7d50 use 0x22b6070 and 0x2dc2a60.
0x22b6cd0/0x22b7510 use 0x22b6220 and 0x2dc31b0. These groups cross the
two consumer families. All offsets below are relative to worker entry.

The +0x169 result at stack+0x50 splits into three 24-byte records. Calls
at +0x1d7 and +0x1f2 transform the first two with byte 24 and the callback.
The +0x268 branch tests byte 25 restored via +0x526. Nonzero includes
+0x286 and supplies 72 bytes at stack+0x200. Zero stores the high-bit
marker and 48 bytes there, leaving the third record at stack+0xc0.
The +0x363 call takes a result slot, accumulator, first consumer's 24 bytes
and that assembled payload. Transform and insertion names are inferences.

## Implementation and comparison

Previously advance_selector stopped at the calls. join_selector now connects
that path to insertion using supplied effect results. The static oracle
follows decoded moves, loads, stores and the flag branch with synthetic
helper outputs. It compares every transferred word and the ordered calls
through the worker join, excluding padding. No captured execution or mask.
360/360 rows matched twice-built Rust at opt 0 and 3. Four separate changes
to the second source displacement, flag branch, insertion call and marker
changed expected rows. See results.json and the raw log.

No helper internals, exceptional returns, actual target ABI equivalence,
compiled window, placement registration or full gate claimed. Next resolve
the insertion result discriminator and retained record destruction.
