# RE-007 #3916 risk | Promoted source removal

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d434afef96f4b893b119f5d624694d64a53ef980 supported ring removal
only. MergeSource in src/node115-position-transition/src/physical.rs
now consumes rebased trees and supports repeated key removal.

## Reproduce

Run `bash research/work-items/RE-007-position-update-115/source-remove-3903700/replay.sh`
from repository root. See offline.log for locked tests, input hashes, tool
versions, FDEs, raw disassembly and unmasked output comparison. Static
analysis and independent Rust only. ELF text file offsets are VA minus 4096.

## Evidence

The call at 0x42061db reaches 0x3ce5cf0. The tree path calls 0x3903700
with the header at +8 and a key reference. The latter searches unsigned
keys at +0x2c8, follows +0x328 edges, skips decrement on absence, calls
0x35b8800 on a hit and decrements tree length at 0x39037eb. Root collapse
installs edge zero and clears its parent. Existing rust-alloc catalogue
records node115-rsc-3903700 and node115-btree-ancestor-359e880 are raw
matches. node115-w4-thinlto-rust-alloc-35b8800 is relocation qualified.
These justify using standard BTreeMap for logical deletion. Internal hits
descend the left edge then rightmost children before calling 0x359e880.

0x3ce5d1c reloads collection length at +24 unconditionally. SETB at
0x3ce5e55 tests below 32 even on misses. 0x3ce5ee9 calls 0x3db0ea0
to collect remaining entries. 0x3ce5f76 installs the ring with head zero.
0x3ce5f8e returns the saved row. No source active counter update.

## Implementation and comparison

Change types: non-ui
Test results: 36 tests per profile. Two builds each matched 622588 bytes
over 90 sequences, 4862 hits and 654 misses. 57 hit and 14 miss conversions.
Proof of change: compare.py uses decoded bulk construction, insertion and
forward cursor from the adjacent packets, checks removal calls and the
threshold directly, then uses ordered dictionary deletion and the shift
rule from ring-removal-3ce5d25. Checks returned payload, representation,
dimensions after each request and final live rows. Three mutants failed.
Runtime logs: [offline](offline.log). No captured execution.

Assumes valid sorted unique inputs with live tags 0/1 and successful
allocation. Logical source only, no claim about identical node topology,
release order during rebalancing, panic paths or compiled placement.
No new registration or gate. Next connect both passes of 0x4205f50.
