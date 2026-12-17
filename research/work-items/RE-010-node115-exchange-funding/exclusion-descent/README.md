# RE-010 #3919 exchange funding exclusion descent

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5c03735e278e53d954361ab5686127631f058399. Independent MIT addition in
src/node115-funding-read-reset. The direct read previously stopped at None.
FundingBatch::collect_reads now folds these observations into settlement inputs.
The exchange transitions packet already covered a leaf. This adds internal
descent and a compiler comparison without changing the exchange crate.

## Reproduce

From repository root on Linux x86-64 run the following. Only authored code runs.
The log includes source hashes, tool versions, actual readelf FDE and slot rows,
target and compiler disassembly, and output hashes for each synthetic tree.

```bash
p=research/work-items/RE-010-node115-exchange-funding/exclusion-descent
bash "$p/replay.sh" | sed '/^$/d' > work/descent.log
diff -u "$p/offline.log" work/descent.log
```

## Evidence

Change types: non-ui

Proof of change: In ELF VA [0x2bdfc87,0x2bdfda9) within the begin-block FDE,
the call via 0x64e7898 returns tag 1 for a value. Other results take positive
zero to the common insertion at 0x2bdfcb1 → 0x2dc13a0. Only keys ≤9999
test metadata +0x4c8/+0x4d0. At each level the unsigned scan takes the count
from +0x62, keys from +8 and children from +0x68. Equality bypasses append
even at an internal separator. A smaller query selects the current edge,
exhaustion selects the last edge. Height underflow or null root selects
append, growing through 0x64e78a0 when full. The temporary list is an
observation. No external reporting effect is inferred.

Test results: 40,012/40,012 static decisions matched Rust over keys 0 through
10001 and u64::MAX for null, 11, 143 and 1727-key trees. Each decision uses
decoded instructions from 0x2bdfcf8 to the append or skip edge. The driver
also checks positive zero and map cardinality. Four overlays change the
threshold, equality, descent and child base. Each flips its witness.
Three tests passed in each profile including duplicate reads, two exclusion
sets, negative zero and payload retention. Two release builds agree on
collect_reads. At VA [0x2bdfd30,0x2bdfd55) against symbol +0xc0..+0xe5
31/37 bytes agree. Offset 4 is the exhaustion jump displacement, the other
five reflect the key and index registers. Zero masks, one unmatched scan,
no whole-function or window registration request.

Runtime logs: [offline.log](offline.log) and replay.sh. The .text mapping uses
VA minus 0x1000. The evaluator contracts valid metadata, direct helper
results and normally returning allocation. It stops before append and map
mutation. No physical map, unwind or whole-node equivalence or gate claim.
Next resolve the growth helper reached on the append edge.
