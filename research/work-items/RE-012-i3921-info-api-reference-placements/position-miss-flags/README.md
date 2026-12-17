# RE-012 #3921 Info API group miss early returns

Component info-api, Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4cb6738905798c23972d4ff3976d5becea4ec1fa. Rust in src/info-api/src/position/{cache,caller}.rs, existing Cargo locks unchanged.

## Evidence

Change types: non-ui
Runtime logs: [static ranges, sources and comparisons](offline.log), [baseline](before.log), [tests](tests.log).
Proof of change: project_cached stopped at every miss. New project_group_value projects one response including early zero returns through saved account margin and price. Original occupied-only API retained.

ELF VAs, text offsets VA minus 4096. 0x2c7ffd8 builds the closure passed at 0x2c80023. The vacant branch at 0x24226ff loads state, copies twenty user bytes and reads the group before calling 0x2c65980 with ECX=1. The ring branch passes RAX as RCX to 0x24bfa00, which writes the key and value at 0x24bfae4/e8. 0x242277f selects the inserted word and 0x2c8002b reads it. Assume successful insertion and stable snapshots. No writeback or allocator behavior modeled.

0x2a8a600 uses state +0x14e8 for count and +0x14e0 for rows. The singleton compares 16+4 bytes at +72 and returns row +8. Empty or unequal selects the relocated default at 0x64fd9b0. Hits also test its +64 guard. File guard 3 needs initialization, represented by a local stop. Fixtures supply synthetic initialized bytes. The tag at value +60 selects flag bit zero at state +0x7b8 for tag 4 or +0x7b9 otherwise. Set flags and tags below two return zero via 0x2c65c6b. Clear tag two reaches 0x2a88a20. Remaining clear cases enter 0x2c659e2. Names are inferred, including GroupAggregate. These two continuations and indexed users remain open.

Test results: 621 cases per build including 397 numeric outputs, individual user-byte mismatches, high flag bits, wrapped and empty misses, bad pointers, uninitialized default on hit, group bound and occupied bypass. Expected flag table from the branches above, numeric oracle from position-cross-ring. Range bit flips rejected.

## Reproduce

From repository root with work/ present. Only independently built Rust executed. Tool versions and source hashes in offline.log.

```sh
p=research/work-items/RE-012-i3921-info-api-reference-placements
bash "$p/position-miss-flags/before.sh"
python3 -B "$p/position-miss-flags/replay.py" | diff - "$p/position-miss-flags/offline.log"
bash "$p/position-accounts/tests.sh" position-group-cache/replay position-cross-ring/replay
make verify catalogue-check
```

No compiled placement, mask, gate or whole-function equivalence claim. Next verify indexed selection via 0x26fe6d0.
