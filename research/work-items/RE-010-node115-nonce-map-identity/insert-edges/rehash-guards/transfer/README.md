# RE-010 #3914 — nonce reserve resize transfer

Linux x86-64 node #115 l1-shared, ELF VAs, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 64d856c7ee57f1ab192c81afb1ece5bf421c17a9. Static observations
and conditional interpretation. Only this directory changes.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
(59807616e). Reuse the parent nonce_lookup Cargo.lock, offline
ThinLTO profile with overflow checks and vendor remaps in
lookup-find/replay.py. No captured execution.

    d=research/work-items/RE-010-node115-nonce-map-identity/insert-edges/rehash-guards/transfer
    python3 -B "$d/transfer.py" >work/transfer.log && diff -u "$d/offline.log" work/transfer.log

## Evidence

Change types: non-ui
Test results: edges.pair with inspect on the same two independent work/l1dec25 Rust builds as ../relocate produced equal reports. Probe inputs unchanged across the coordinator sync. All 129 non-padding instruction deletions and 28 branch displacement changes rejected. Checked all 65536 first-group sign masks.
Proof of change: Previous allocation and resize packets established allocation and guard disposal. Between these, compare the entire transfer loop [0x2f620,0x2f73a) to [0x3ee1390,0x3ee14a9) inside reserve_rehash selected through the nonce insert slot 0x64e6290. Pair all 14 jumps, including eight outgoing edges to seven cold blocks, and resolve their location records and calls.
Runtime logs: offline.log records caller linkage, both body hashes, setup from 0x2f5e3 and 0x3ee1364, paired loop bytes, linked destinations and controls.

## Implementation and comparison

One unequal slice, 282 vs 281 bytes. No byte masking or aligned credit.
Compare decoded operands by register role, with explicit schedules
for the index load, counter and extra base reload. Padding must decode
as NOP. The setup is logged for inspection outside the comparison.

Both read the live count at table+24 and skip scanning on zero.
The probe spills remaining count at rsp+8. The target decrements rcx.
After the first inverted pmovmskb only the low word participates in
the emptiness test. Further groups invert exactly 16 bits. For a
nonempty group tzcnt and bits & (bits-1) consume lanes in increasing
order. The synthetic mask test checks this ordering against direct
enumeration, including exhaustion with high bits still set.

The probe keeps old control in rsi and advances r9. The target advances
rsi and reloads [rbx] at 0x3ee13d6 and 0x3ee148f. Assuming distinct
allocations and stable table metadata, both read the backward qword
index, check it against r14 and select the cached hash at row*64+32.
The new table receives the high seven bits at the candidate and
mirror, then that same index at control - 8*(candidate+1). The count
test follows the copy. No row payload moves in this loop.

## Results and limitations

Assumes valid counts, bucket masks and initialized storage. The
comparison checks explicit instruction relationships, without a proof
of all machine states or panic body identity. No registration or gate
change. The dependency already has node115-w20-vendored-deps-3ee0ed0.
Next reconcile the zero-count and underflow paths at 0x3ee14e7 and
0x3ee14b7 with the probe's shared subtraction at 0x2f744.
