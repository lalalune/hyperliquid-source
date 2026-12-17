# RE-006 #3915 TWAP insertion call and source-location identity

Orderbook, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 605a1b1ca821d035a1109268632d19cbfe8f7386.

## Reproduce

From the checkout root using Python Capstone and GNU readelf (versions
in edges.log), with the pinned ELF and catalogue present, run offline.

```sh
p=research/work-items/RE-006-node115-twap-finish-source/order-insert
python3 "$p/edges.py" >work/entry.log
diff -u "$p/edges.log" work/entry.log
```

## Evidence

Change types: non-ui
Test results: make verify and make catalogue-check passed on base. Complete
linear decode of four FDEs, both incoming calls and 26 external references
checked. Rejected 1360 byte mutations, 13 shifted edges and four wrong peers.
Runtime logs: edges.log records static bytes, hashes and dynamic relocations.
Proof of change: order-storage established selected transitions. Now both
calls at 0x5a10ad0 and 0x5a10d70 lead to the same source location and
equivalent instruction streams with precisely four distinct callees.

## Comparison and interpretation

ELF VAs [0x4dd1790,0x4dd1ce0) and [0x4dd7800,0x4dd7d50) differ in 33
bytes. Compare 1308 bytes directly and resolve all 13 signed disp32 fields
per body from the next instruction. Internal jumps land on decoded starts.
Nine external addresses agree. The four pairs below bind to the previous
Rust comparisons by complete body digest or registered window digest.

| Call offset | First | Second | Evidence |
|---|---|---|---|
| 0xce | 0x5b91300 | 0x5b80b40 | tree-demotion |
| 0x1ff | 0x516eb70 | 0x515c7b0 | promotion-builders |
| 0x2ca | 0x57e9850 | 0x57eadd0 | VecDeque insert_mut |
| 0x4b5 | 0x51f22f0 | 0x51f13e0 | VacantEntry insert_entry |

The hit at +0x2f5 and post-insert check at +0x4cc both reject unsigned
index >= length at +0x4eb. A nonzero word returned at stack +0x20 after
insert_entry bypasses the second check. This fits a combined occupied
entry representation. The panic supplies 20 bytes at 0x9171a2 and location
0x649cc08. Its relocated path is base/src/l1_map/entry.rs, line 64,
column 17. The indirect call resolves to core Option expect_failed.
This identifies the failure site, without establishing reachability for
valid storage or naming the surrounding generic function.

No compiler credit for target-to-target comparison. Exploratory Rust with
separate ring and tree entry arms produced 1600 bytes versus 1360.
No registration, gate, runtime, exception-table or transitive closure claim.
Next compare a unified Rust entry implementation across both FDEs.
