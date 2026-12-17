# RE-004 #3908 final quantity removal across account storage

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fe624f37e819f3cc1ffdea596e8e369ef9216334. MIT Rust in
src/node115-spot-scalar-conversions/src/lib.rs.

## Reproduce

From root run bash research/work-items/RE-004-node115-spot-amount-batch-handoff/account-removal/replay.sh
on Linux x86-64. See offline.log for FDEs, tools, hashes and output.
Default linker. Static inspection and independent Rust only.

## Evidence

Change types: non-ui
Proof of change: The resolved store previously returned a cleanup flag.
SideTwoAccounts::remove_quantity now performs the non-inserting search,
inner removal and conditional outer erase.
Runtime logs: offline.log
Test results: 1920 cases at each of opt 0 and 3, 8974752 output bytes
per build. Twelve Cargo tests passed.

ELF text VAs minus 4096 give file offsets. 0x2d32b38 calls 0x2d2d020.
Assume the first probe returns tag two. The search on owner +24 uses
20-byte keys or 0x24c55a0, bypassing the entry initializer. The absent
test at 0x2d2d610 returns 212 before testing inner length at 0x2d2d6a9.
See quantity-removal and tree-demotion for the inner operation. Zero
length selects 0x2d2d743. Ring lookup repeats before 0x24cddc0 moves
56-byte rows and decrements length. Tree removal at 0x243f9d0 calls
0x26e10e0 which decrements length at +16 relative to owner +32.
Only then does 0x2d2d767 test owner +48 unsigned below 32 with the
tree sentinel and collect through 0x236de50 (see account-entry).

## Implementation and comparison

Synthetic seed 3908, sorted unique keys. Compare the entire logical map,
both variants, result and retained bytes with a flat dictionary projection
using decoded branch constants. 432 erasures include 120 outer demotions.
648 nonfinal removals, 624 misses and 216 deleted absent markers.
Changing the strict threshold diverges at byte 6156216. Unconditional
successful erase diverges at byte 1009. The temporary mutation builds
resolve the unchanged hash module by absolute path.

## Results and limitations

Stable containers allow reuse of the occupied position. Valid descriptors,
successful allocation and no competing first-store result assumed. Marker
corruption is a control only. Physical movement, destructor and unwind
equivalence remain open. No masks, compiled placement, registration or
gate requested. Next join the event caller to cleanup before indexed
view conversion, including failure exits.
Before rebase at 4f2906ac4, make verify passed. make catalogue-check reported
"Stale catalogue: README.md" outside this change.
