# RE-012 #3921 — user abstraction response tags

Component info-api. Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 75c8c652c2de7d788a1c2de2944af23a7c4b0a81. Independent src/info-api/src/handler.rs SHA-256 efd59db085363e285aae7bc006a0aedd79e49a06127f659ed1f4b970c07f6d62. Existing Cargo lock unchanged.

## Evidence

Change types: non-ui
Runtime logs: [baseline](before.log), [new requests](after.log), [offline decoding and comparisons](offline.log), [focused suites](tests.log).
Proof of change: both routes formerly returned the generic envelope even for short keys. Both now use existing required-address validation and return the selected scalar.

Replayed info-query-links for the request, guard and response edges. ELF VAs in offline.log with actual FDE ends, hashes and focused bytes. Both timing paths call 0x2a8a600 then read value +60. The guard at 0x64fd9f0 starts uninitialized. The two relocated vtable methods call through the first word of 0x64fd9b0 and copy the 64-byte result. Its relocated constructor writes little-endian 0x0200 at +60, hence tag zero on a miss after successful initialization.

0x2a50320 returns the low byte of R12. Tag four selects three unless +0x7b8 equals one. Other tags select bytes of 0x04020100 unless +0x7b9 is nonzero. Both overrides select one. 0x2ede720 quotes the string from the signed offset table at 0x641f40. 0x2a430d0 instead selects zero on tag four or override and otherwise indexes 0x10002. 0x2ef7ac0 copies unquoted JSON. Field names inferred. Scope assumes valid tags, boolean flags and a preselected snapshot. Address error wording and status inherited locally, no target error equivalence claimed.

## Reproduce

Repository root, rustc and cargo 1.95.0, Python 3.12.3, Capstone 5.0.7. Run probe.sh with the packet retained on the base for before.log. Only local Rust executes.

    d=research/work-items/RE-012-i3921-info-api-reference-placements
    bash "$d/abstraction-queries/probe.sh" | diff - "$d/abstraction-queries/after.log"
    bash "$d/abstraction-queries/test.sh" | diff - "$d/abstraction-queries/offline.log"
    bash "$d/position-accounts/tests.sh"
    make verify catalogue-check

840/840 per Cargo profile, five stored modes by four flag pairs by hit and twenty key mutations by two requests. Corrupt table bit changes 202 responses. No masks, compiled placement, lock execution or full gate claimed. Next connect raw indexed account reads to the handlers.
