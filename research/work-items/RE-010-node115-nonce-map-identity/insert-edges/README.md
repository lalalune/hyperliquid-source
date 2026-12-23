# RE-010 #3914 — nonce insertion control flow

Component l1-shared, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1eadc8d38b2f88783057165b13c880ee5f1351cf. Static observation.
Only this packet changes. No registry addition or gate requested.

## Reproduce

From root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0 (59807616e),
run the following. This uses the sibling lookup-find/replay.py builder and
RE-001-node115-l1shared-low-nonce-lookup/probe Cargo.lock unchanged, offline
locked release ThinLTO with four codegen units, overflow checks, retained
relocations and the two vendor remaps in that builder. No node execution.

    d=research/work-items/RE-010-node115-nonce-map-identity/insert-edges
    python3 -B "$d/edges.py" >work/edges.log && diff -u "$d/offline.log" work/edges.log
    objdump -d --start-address=0x63f0a50 --stop-address=0x63f0a60 artifacts/node/115/hl-node

## Evidence

Change types: non-ui
Test results: pair() passed on two fresh build() outputs work/freshfind{1,2}/out/release/nonce_lookup at the base above. Both linked .text hashes agree. GNU objdump 2.42 identifies _Unwind_Resume@plt at 0x63f0a50 and 0xb06c0 in the probe.
Proof of change: the entry checker previously compared only slices of insert_unique. Follow lookup +228 to the complete compiled symbol and target FDE [0x3ec72b0,0x3ec76c1). Both decode to 253 instructions. 221 are byte-identical by ordinal. All 34 jumps land on the corresponding instruction, including the widened jbe at 0x3ec757b. All seven RIP-relative Location references agree on file bytes, line and column after resolving pointers. All nine calls are paired by compiled relocations and target destinations. See offline.log for VAs, slots and sizes.
Runtime logs: offline.log retains both complete bodies and 91 single-byte displacement rejection checks. No runtime or chain input.

## Results and limitations

One unequal extent (1036 vs 1041), zero byte-window credit, no masks.
The target calls through 0x64e6290 and 0x64e6288 instead of rel32 (+2 total),
drops a NOP prefix (-1), and widens jbe (+4). Call labels are inferred
from the Rust symbols and existing dependency records including
node115-w20-vendored-deps-3ee0ed0 and node115-coll-w12-43bbb80.
This checks instruction order and explicit edges, not exception tables,
PLT binding or callee identity. reserve_rehash (1954 vs 1953), grow_one
(38 vs 100) and sdallocx (152 vs 165) remain unequal. Next compare both
finish_grow edges to the actual 233-byte helper and inspect grow_one's
third route into it.
