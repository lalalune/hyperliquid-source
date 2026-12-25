# RE-010 #3914 — in-place nonce table control conversion and mirror

Linux x86-64 node #115, l1-shared, ELF VAs, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 436cf6ec29983188060214a99002be60963fb01f. Static observations
and derived lane model. Only this directory changes.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, GNU readelf 2.42 and rustc 1.95.0 (59807616e). Uses the locked
nonce_lookup probe and lookup-find/replay.py offline ThinLTO build
and remaps unchanged. Only source builds and static reads.

    d=research/work-items/RE-010-node115-nonce-map-identity/insert-edges/rehash-guards/control-mirror
    python3 -B "$d/mirror.py" >work/mirror-check.log && diff -u "$d/offline.log" work/mirror-check.log

## Evidence

Change types: non-ui
Test results: run() on both fresh work/l1alloc builds produced identical reports. The probe inputs are unchanged since e9b8f002e6. Rejected all 198 target code and 16 constant byte mutations. Seven synthetic sizes exercise one and multiple groups and all 256 byte values.
Proof of change: Prior guard work established the cleanup layout. This follows the capacity jbe at 0x3ee0f23 to [0x3ee0f42,0x3ee0f78) and its successors [0x3ee100f,0x3ee109f), including both conversion loops and the mirror call before guard setup.
Runtime logs: offline.log includes the insert_unique edge, complete slice bytes on each side, decoded instructions, relocation tuples and readelf dynamic records.

## Implementation and comparison

The insertion slot selects hashbrown reserve_rehash at 0x3ee0ed0
(FDE size 1953) versus 0x2f160 (symbol size 1954). Compare relative
[114,168) and [319,463). Both slices are normalized-only. Of 198
bytes, 186 agree raw. Exclude only four bytes each at +331 and +402
(PC32) and +436 (GOTPCREL). All three compiled addends are -4.
Both data references select 16 copies of 0x80 at 0x454f80 versus
0x1be50. The call at 0x3ee1082 selects 0x64df568 versus 0xb92b8,
both GLOB_DAT memmove@GLIBC_2.2.5. No runtime binding claim.

## Results and limitations

For B = mask + 1 the code visits ceil(B/16) groups in pairs with a
single-group tail. Signed zero greater than lane followed by OR with
0x80 maps occupied bytes to 0x80 and negative lanes to 0xff.
The unsigned mask < 15 test selects destination control+16 and
length B for four or eight buckets, preserving the 0xff gap.
Otherwise it copies 16 bytes to control+B. The model illustrates
these instructions on synthetic data with empty padding. It does
not run captured instructions or model subsequent bucket movement.

No new registration, full-function equality or gate. Next trace
the second mirrored write at 0x3ee10dd through the relocation loop.
