# RE-010 #3920 · RegisterAsset conditional bound and new-row context

Component dex-registry, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e31c2430ad7971d40530339c08c849d07e495c0e.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log) from
`bash research/work-items/RE-010-node115-dex-disable-precedence/registration-prefix/replay.sh`
at this revision's root. Rust/Cargo 1.95.0 locked offline, Python 3.12.3,
Capstone 5.0.7, binutils 2.42. No captured execution.

Proof of change: After [caller selection](../registration-principals/README.md),
both tags in ELF VA FDE 0x2c47660..0x2c4d2e9 load R8/R9 from action
+0x90/+0x98 and pass +8 data as the last stack argument to
0x2c46270..0x2c472b3. Following a repeated name bound, SETA at
0x2c462cd tests unsigned R9 above 922337203685477579. AND with BL
(saved low byte of R8) tests bit zero only. A hit yields AX=0x154
via 0x2c46712 and the output store at 0x2c467ff.

On a miss with non-sentinel payload, 0x2c46332 skips existing-row
relookup with AL=1. CMOVNE supplies a null context exactly for dword
[exchange+0x3a40]==2. The argument to 0x2c4e2c0..0x2c4e548 contains
context at +0x10, caller at +0x18 and AL at +0x2d. Two packed byte
comparisons combine 16 bytes and a zero-extended final dword. An all-zero
caller skips the context check. Otherwise null yields 0x190 before
the +0x2d test. On this path a present context or zero caller gives
0x1a2 with byte +0x18 set to 2. The outer helper forwards failure at
0x2c4644c. Success means continue validation only.

Test results: Base lacks check_helper_prefix. Patched src/dex-registry
registry.rs and tests/integration.rs pass 7/7 debug and release. compare.rs
checks Rust against a static model using decoded immediates, asserted
branch directions and a lane mask. New-row cases cover six flag words,
six values, six context tags and 21 addresses. Matched 4536/4536
(2862 continue, 1134 bound, 540 absent). Altering threshold, absent
tag and mask sense changes 378, 1080 and 567 outcomes respectively.
This is a manual control-flow projection. No compiled comparison,
normalization, registration or gate request. Field names and units
remain unknown. Existing routes stop before 0x2c46338. Next follow
the new-row deployer lookup at 0x2c466d7 and both 0x2c4694c outcomes.
