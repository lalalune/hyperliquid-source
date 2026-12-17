# RE-004 #3908 — where does the updated quantity go on reschedule?

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9a8994969ee4a4c2fb351a51d165b34b13b28942. Independent MIT Rust
src/node115-spot-scalar-conversions/src/lib.rs.

## Reproduce

Run from repository root with this directory as D.

    D=research/work-items/RE-004-node115-spot-amount-batch-handoff/quantity-schedule
    bash "$D/replay.sh"
    bash "$D/controls.sh"
    bash "$D/../quantity-dispatch/replay.sh"
    bash "$D/../quantity-removal/replay.sh"

Linux x86-64, default linker. Versions and hashes in offline.log.
Synthetic data only. Final line of offline.log is the JSON body record.

## Evidence

Change types: non-ui
Proof of change: base ends at an action or separate ring deletion.
schedule_quantities applies that action to the live heap or ring.
Test results: 4096 events per build, opt 0 and 3, six Cargo tests.
Runtime logs: offline.log and controls.log.

ELF VAs, text offset VA minus 4096. Caller 0x2d30eb0 (full dump in
quantity-dispatch) passes the owner and 40-byte payload at 0x2d31517.
FDE [0x24b96e0,0x24b989e) appends at old length, updates +16, then
compares the saved item against parent (index-1)>>1. SETL/SETG at
0x24b97a7 give signed order on +8. SETA/SBB give unsigned order on
+12 and +16. Equal time reaches memcmp on +20 for 20 bytes, verified
by relocation. Equal account reaches the unsigned qword comparison
at 0x24b9851. Only a greater parent moves down. Whole records move
including the final qword. No existing entry is coalesced.

## Implementation and comparison

Seed 3908, 64 sequences of 64 distinct event invocations. Each supplies
a resolved singleton ring, tag 200 with clear mask bit, equal time
candidates and a shared heap within the sequence. The sibling threshold
projection determines the action. Decode comparator operands and branch
sites, manually project the sift loop and compare every heap byte after
each action plus all retained or returned value bytes. 3589 insertions,
507 removals, 948 equal comparisons, 431 signed first-word controls.
Base lacks schedule_quantities. Ignoring the last account byte diverges
at output byte 2955. Dispatch and removal regression replays also passed.

## Results and limitations

Full optimized enqueue_side_two object section 474 bytes versus 446
target bytes. 425 differing offsets in the common extent, no masks.
Object uses memcmp and RawVec growth plus bounds panic paths and
their data. Target growth via 0x64e5c18 unresolved. No registration,
helper identity, linked image or full gate requested. Allocation,
time helpers and account resolution assumed successful. Tree signals
remain explicit pending effects. Next trace 0x243f3e0 and post-removal
tree length below 32 at 0x2d2d417.
