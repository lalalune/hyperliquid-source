# RE-004 #3908 side-two submissions across account boundaries

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ed7f1066292ee91b978faf74ca015ebd3707217d. MIT Rust in
src/node115-spot-scalar-conversions/src/indexed.rs.

## Reproduce

Run bash research/work-items/RE-004-node115-spot-amount-batch-handoff/account-submission/replay.sh
from root. offline.log records tools, FDEs, hashes and results. Static
ELF analysis and independent Rust with default linker. Synthetic input only.

## Evidence

Change types: non-ui
Proof of change: SideTwoBatch was scoped to one account. SideTwoLedger
now routes each staged submission through the outer account entry while
sharing the counter, journal and deadline queue.
Test results: 3072 transitions per optimization level (0 and 3), matching
7774944 bytes each. Prior deadline, entry and dispatch regressions and 11
Cargo tests passed.
Runtime logs: offline.log

ELF text VAs minus 4096 give file offsets. At 0x2d36879 R12 points
to input +128. The 16+4 bytes at 0x2d370a8..0x2d370c1 go to stack
+616, or +88 relative to RSI at 0x2d37132. The receiver sets RBX to
this address at 0x2d2e184. Its last four bytes matter even when the
prefix matches. The journal length store at 0x2d2e356 precedes queue
insertion at 0x2d2e398. With equal deadlines 0x24b9824 selects a
20-byte memcmp via 0x64dfb50 before the unsigned sequence comparison
at 0x24b9851. After enqueue, R14 advances by 24 and RBX passes to
0x2dba200 followed by 0x2423d30. See account-entry and account-upsert
for the nested map paths and side-two-deadline for the counter.

## Implementation and comparison

Reuse the seed 3908 deadline fixtures with one clock per group and
addresses differing in byte 19. Compare the counter, status, successful
entry fields and entire heap after each step, then all nested rows and
variants against sorted dictionaries. 2793 successful writes include
416 same-account replacements. 167 pair stops and 112 skipped records.
16 final outer trees and four inner trees. Omission of sifting diverges
at 1717 writes. Collapsing accounts at saturation fails 16 groups.

## Results and limitations

Valid clocks and initially empty maps. Supplied decoded account and
metadata, successful allocation. Stops expose prefix writes only. This
does not model native continuation after a stop, inactive entry bytes,
allocator layout or other sides. No compiled identity, masks, registration
or gate. Next trace outer account removal and cleanup after the final
inner quantity is removed at the terminal handoff.
