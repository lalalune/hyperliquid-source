# RE-010 #3914 — nonce reserve in-place bucket relocation

Linux x86-64 #115 l1-shared, ELF VAs, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6b5d440e2743039fbecb67f4e68667ab6433a4b8. Static observations
and conditional interpretation. Only this packet changes.

## Reproduce

From root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0
(59807616e), same locked offline nonce_lookup probe and ThinLTO
flags and remaps as ../../edges.py via lookup-find/replay.py.

    d=research/work-items/RE-010-node115-nonce-map-identity/insert-edges/rehash-guards/relocate
    python3 -B "$d/loop.py" >work/loop.log && diff -u "$d/offline.log" work/loop.log

## Evidence

Change types: non-ui
Test results: edges.pair with inspect on two fresh build outputs in work/l1dec25/{one,two} produced identical reports. Both parent allocation and control-mirror reports reproduced exactly. All 1086 single-byte low-bit changes rejected. Exhaustive group arithmetic for powers of two from 4 to 256.
Proof of change: The earlier conversion comparison stopped at 0x3ee109f. Follow insert_unique through 0x64e6290 into reserve_rehash and compare [0x3ee109f,0x3ee12be) with [0x2f32f,0x2f54e). All 14 external jumps resolve to ten paired blocks with matching Rust Location data and four panic destinations by role.
Runtime logs: offline.log contains the caller, full function hashes, paired instruction bytes, cold paths through the calls, relocations and synthetic arithmetic counts. No captured execution.

## Implementation and comparison

529/543 raw bytes equal. The 14 rel32 fields listed by offset from
reserve entry in the log are local branches without ELF relocations.
487/487 bytes outside these fields agree. Each field is checked against
both destinations. Internal branch bytes and destinations agree by
offset. The target FDE is 1953 bytes and the probe symbol 1954.
The slice ends after the growth store, before a target-only mov rdx,rbp.

## Results and limitations

At 0x3ee10f9 subtracting a control from zero overflows only for 0x80.
The backward qword at control - 8*(i+1) selects a 64-byte row,
bounded against r14, with cached hash at +32. The first sign bit
in a 16-byte group selects a candidate, with cumulative steps of
16,32,... and a base-group retry for a wrapped occupied slot.

At 0x3ee11c6 both distances from the masked home bucket are XORed,
masked and compared with 16. Equal group numbers keep i and write
hash >> 57 at i and ((i-16) & mask)+16 (0x3ee10dd). Otherwise
0x3ee1209 and 0x3ee1210 tag the destination. Old tag 0xff clears
both source controls and copies the index. A pending destination
swaps indices and retries the displaced row at 0x3ee1140 without
advancing i. For valid power-of-two B, growth becomes B-1 for B
below 9 or 7B/8 otherwise, less the live count in either case.

The arithmetic tests illustrate these predicates on synthetic indices.
No runtime, unwind or panic body claim. No registration or gate change.
The vendored dependency already has node115-w20-vendored-deps-3ee0ed0.
Next compare the distinct resize transfer loop starting at 0x3ee1364.
