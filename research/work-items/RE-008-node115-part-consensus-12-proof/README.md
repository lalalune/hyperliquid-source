# RE-008 #3926 · Long nested history projection

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker part-consensus-12. The std-only crate's lib.rs compares ordered key slices and logical 64-byte rows. Its nested_history.rs supplies the former from a fixture tree. This extends the [short projection](../RE-008-node115-history-nested-key-projection/README.md) beyond 20 keys. No change to the [row comparisons](../RE-008-node115-execution-order/README.md), descriptor ownership or physical 64-byte traversal.

## Observations

The replay joins .eh_frame records to indexed starts, decodes six complete extents, checks internal direct branch destinations and resolves selected calls. Three calls from 0x2af6580 reach 0x22bad90. After collection, 0x22baf0d compares the **collected length** with 21. Unsigned jae takes the buffer and length to GOT 0x64e4df8 → 0x4f3cef0. Both sort paths rejoin at 0x22bae54 before 0x1cdcdb0 performs the previous study's 16+4 byte equality and compaction.

At 0x4f3cf30 scratch capacity 205 branches away from the 204-element stack buffer. In the tested range capacity equals length (0x4f3cf0d..30 computes max(min(n,400000),ceil(n/2))). At 0x4f3cf9f the length below 65 sets r8b before calling 0x4f67a40. The run test compares next against current by imported memcmp over 20 bytes and branches on nonnegative. The same import occurs in the helper reached through 0x64eb418 and the backward merge, where a nonnegative result selects r15. See offline.log for addresses, opcodes and the mutated threshold and width rejected after redecoding.

## Interpretation and limits

The release object's projection references stable_sort, whose unsigned below-21 branch relocates to insertion sort. The other path references driftsort_main. Its 205 and 65 comparisons and drift's memcmp merge agree with the target. Prior registered comparisons cover [main](../RE-002-node115-hashbrown-collections-drift-link/README.md), [drift](../RE-002-node115-sort-reverse-link/README.md) and [quicksort](../RE-002-node115-hashbrown-residual-sort-link/README.md). Together these support ascending stable slice sort followed by exact deduplication. Stability among identical keys is unobservable here.

Only 0x4f67fe0..0x4f68013 versus local drift+0x420..0x453 was compared bytewise. 47 bytes agree excluding the four memcmp displacement bytes at +22, with both symbols checked. All three complete local helper lengths differ (340/1772/3259 versus 326/1763/1463). Zero new registerable bodies. 0x22bad90 and 0x26a7880 remain unmatched. No native execution, allocator equivalence, general CFG proof, consensus transition or gate claim.

Removing LongSortRequired changes the public error enum. Declaring 21 for a 20-key image now returns CountMismatch. Image size, representable allocation and minimum leaf checks bound corrupt fixture requests and recursion locally. They are independent of native failure semantics. Ordered and deliberately irregular reverse/duplicate fixtures exercise 21, 64, 65, 204 and 205 including internal separators and final-byte differences. Irregular fixtures do not imply such trees arise in normal insertion.

## Evidence

Change types: non-ui

Test results: Linux AMD64, rustc 1.95.0, Capstone 5.0.7, pyelftools 0.32. Tested working tree over 5978c354e7b99cf9945660656bae326472edcff3. Debug and release each passed 6 unit and 5 integration tests.

Proof of change: before.log captures the new long_history test alone on b2e0fbe83da214435193396931804cbf71e77480 before implementation (same crate as tested base), failing at 21 with LongSortRequired. Append the long_history filter to the debug command to isolate it.

Runtime logs: before.log, tests.log (debug then release), offline.log. From repository root run

```sh
p=research/work-items/RE-008-node115-part-consensus-12-proof
s=src/node115-execution-order
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=$PWD/work/c12/target
make doctor
make verify
rustfmt +1.95.0 --check --edition 2021 $s/{,tests/}nested_history.rs
cargo +1.95.0 test --offline --locked --manifest-path $s/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path $s/Cargo.toml --release
python3 -B $p/verify.py >work/c12/replay.log
cmp work/c12/replay.log $p/offline.log
(cd $p && sha256sum -c MANIFEST.sha256)
```
