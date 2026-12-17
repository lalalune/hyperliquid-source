# RE-005 #3917 bridge selection ownership

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base ae16879724ace1d3bd03af3cc19a0bbfcb98cac5.

## Reproduce

Run `bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-selection-owner/run.sh`
from the checkout root. The initial run used --record to save the compiler
output and comparison. The log combines both streams with checkout prefixes
and trailing spaces removed. See run.sh and offline.log for versions,
options and source hashes. Only synthetic independent Rust executes.

## Evidence

Change types: non-ui
Test results: 19 Cargo tests each in debug and release. At opt 0 and 3 each, 11,055 cases matched 51,291,515 projected bytes.
Proof of change: src/node115-bridge-request-abi/src/tracker.rs and lib.rs now expose the owned result previously lost after selection. track keeps the discard behavior.
Runtime logs: [offline.log](offline.log)

The log records ELF VAs, target bytes and complete FDE hashes.
The initial high-bit-plus-one sentinel at 0x368ad12 survives either
skip at 0x368b47f or 0x368b497. The crossing copies the key after the
update and calls 0x4586c60 at 0x368b549 for a primary ring. The allocation
uses length times 104. For valid rows the two input spans fit the new
capacity. The straight path calls 0x45082c0, whose loops copy 32 plus
72 bytes per row and advance the initialized count. The secondary ring
helper at 0x4584da0 uses stride 72. Frame+0x2c8 receives the primary,
+0x2e8 the secondary, and +0x308 the nested key. Six lanes are returned
at 0x368b8fc. Only 28 key bytes are interpreted. The wrapper distinguishes
tree, absent and allocated ring at 0x44d7773 and releases the clone.

## Implementation and comparison

The oracle inserts a single active signer into independently generated
sorted rows, varying insertion position, head and lengths 0 through 65
across both representations. See withdrawal-store-conversion for thresholds.
A second replacement must yield no snapshot. Dropping the tracker before
reading the original copy tests lifetime and isolation. Projected output
contains the key prefix, logical rows and representation marker. The probe
also checks compact capacity and contiguous storage. Four corruptions fail.

Two optimized object builds agree. [records.json](records.json) records
the complete rust-alloc candidate at offset zero in compiler.hex, unlinked.
copy_primary emits 1957 bytes versus 881 in the target FDE. Preserve this
as an extent mismatch only. No masks, aligned comparison or equality credit.
Target copy helpers remain outlined. Relocations, allocation failure,
unwind and tree clone implementation remain open. Tree comparison covers
logical content only. Empty secondary, stable history and tag one required.
No gate requested. Next connect wrapper rejection, tracker and discard.
