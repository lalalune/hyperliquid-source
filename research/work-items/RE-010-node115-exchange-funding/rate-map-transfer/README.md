# RE-010 #3919 exchange funding map transfer

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 54c4f519809f9e7a1abfc5ca6f993586f4aeef36. MIT probe.
The earlier foundation-map-float comparison used a different caller at
0x2c6a119. This checks which of three same-size insertions actually feeds
settlement and compares the funding projection across the storage change.

## Reproduce

From the root with rustc 1.95.0, Python 3.12.3, Capstone 5.0.7 and GNU
binutils 2.42. Only locally authored code runs.

```bash
p=research/work-items/RE-010-node115-exchange-funding/rate-map-transfer
bash "$p/run.sh" > work/transfer.log
diff -u "$p/offline.log" work/transfer.log
```

## Evidence

Change types: non-ui

Proof of change: In FDE 0x2bdf8f0, 0x2bdfb9c initializes four words
(0,8,0,0) at rsp+0x60. At 0x2bdfca3 the map, key and rate enter rdi,
rsi and xmm0. Call 0x2bdfcb1 resolves to 0x2dc13a0. There the ring search
return tag and unsigned length >=64 jointly guard promotion at 0x2dc1540.
Replacement at 64 stays compact. After traversal 0x2bdfda9 copies both
halves to rsp+0x1f0 before timestamp reuse of the old space. The new
address reaches r8 via r14 at 0x2bdfe9b and the call through 0x64e78a8
resolves to 0x44770f0. Coordinates are ELF VAs, code offset VA minus 4096.

Test results: 1,152 writes across three permutations agree on 74,304
ordered key/value bit comparisons between FundingBatch and foundation
L1Map including negative zero, fallback and NaN payloads. Probe builds at
opt levels 0 and 3 agree. The archived unlinked insertion matches 1,038
of 1,090 bytes. Applying its 13 recorded PC-relative relocations using
previously observed destinations yields 1,090 equal bytes without masks.
All 13 changed placements and both sibling call substitutions failed.

Runtime logs: [offline.log](offline.log) includes source hashes, FDEs,
slot resolutions and original versus placed fields. This is a conditional
placement check of an existing normalized window. Destination addresses
are inputs, not independent linker predictions. The six direct helper
extents and target hashes are checked, without claiming their source
identity. No registration or gate change. FundingBatch still uses a
logical BTreeMap. Allocation, unwind, physical tree shape and settlement
reads remain outside the probe. Next trace the compact and tree reads in
the user settlement helper.
