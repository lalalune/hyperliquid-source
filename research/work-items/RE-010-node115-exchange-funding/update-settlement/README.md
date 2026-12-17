# RE-010 #3919 exchange position update through funding settlement

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 10ef2620c51dd8a7f105bfc5d1b20457f94c3d40. Independent MIT Rust and
fixtures based on the parent settlement interpreter and residual-demotion.

## Reproduce

From repository root with cached locked dependencies

    p=research/work-items/RE-010-node115-exchange-funding/update-settlement
    bash "$p/check.sh" > work/update.log
    cmp "$p/offline.log" work/update.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: Base FundingPositions supported residual lookup only.
insert now shares small-tree conversion and returns the displaced position
on replacement. In ELF VA 0x3cd9410 the call at 0x3cd9429 uses the same
lookup as 0x4203d2e. At 0x3cd2726 a hit skips conversion. On misses
0x3cd2731 retains compact storage through 63. At 64 the interpreter
follows 0x388e7c0 through ring collection, sorted input via slot
0x64e93a0, bulk build and final leaf repair. The pending key then enters
0x3708e80 via 0x3cd9494. A compact miss instead calls 0x4546900.
Both return tag 2. Hits exchange 64 bytes at 0x3cd94e6.

[probe.py](probe.py) walks the resulting physical map, checks every key
and uses that same heap for the serial mapper and residual pass. The
sequence of these entry points is synthetic. No intervening block or
size accounting inferred. The count at account +32 is preseeded for
the resulting rows. Case modulo three selects 64 miss, 63 miss or 64
hit. The key cycles through 0,1,3,0,last,2 every three cases. Ring head
is case times 17 modulo 67. Output extends the parent rows by storage
flag and old tag with old fields on hits. Only four assets have rates.

Test results: 36/36 cases per profile including 12 promotions, 12 compact
insertions and 12 replacements. 32 selected accounts produced 128 records.
Four filtered accounts skipped settlement. 13 focused tests per profile.
Both threshold changes, the vacancy tag and debit mutation diverged.
Five rates initially exceeded the parent's single reserve contract.
The first heap placed a tree leaf over record scratch at +0x50000
(first mismatch byte 827). Allocations now have disjoint 0x1400 strides.

Runtime logs: [offline.log](offline.log) includes hashes, FDEs, observed
entries, toolchain, disassembly, fixtures and comparisons. Static only.
Allocation, copies, release, logging and scheduling use synthetic contracts.
No ABI, physical Rust layout, unwind or compiled identity claim. No masks,
registration or gate requested. Next bind leverage metadata on replacement
to the residual notification and verify stale secondary state.
