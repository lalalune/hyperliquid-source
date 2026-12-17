# RE-009 · EVM database open and failure ownership

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
`artifacts/node/115/hl-node`. Base `043140db1f03cf49f10d462436a5f385ad28abb3`.
This extends the [static budget](../RE-009-node115-owned-db-open-budget/README.md)
and [owned native open](../RE-009-node115-owned-native-open/README.md).
The original 1,143-byte negative remains there. This independent witness
uses the same directory registry, shard and RocksDB options on synthetic
files. The two local Cargo packages separate the cache calculation for
the experiment. Their boundaries and the compiler options are hypotheses.

## Call and ownership evidence

The hub fold at 0x37befd0 calls 0x4524660 at 0x37bf00c. The callee
indexes the owner map before checking the group. Its strong increment
at 0x45246f9 precedes the call to 0x44699c0. The directory pointer is saved
at stack +32 before the guard and +24 after it. The guard failure and
the later construction failures release through different stack slots
and the same owner drop at 0x1697d00. On success the pointer goes to
result +80. The [probe](probe.rs) checks both groups against the same
names, a missing key on a rejected path, a failed second open with the
first handle still alive, the last release, persistence and reopening.
A file obstructing the path and an unexpected column family both survive
the failed opens.

The cache override is tested before the conversion to MiB can lose
the high ten bits. At 0x452475d a present override at or above 2^54
branches to 0x45249bc. The test at 0x4524765 handles MiB at or above
2^44. Both select usize::MAX bytes. The clear presence bit selects
2048 MiB. The [cache witness](cache/cache.rs) preserves this split
even when the low bits of the first shift would otherwise look valid.
The fixture checks ten capacities against a wider product, including
both boundaries, without creating enormous caches. Actual database
opens exercise absent, zero and one GiB overrides. The zero family
count at 0x452487f reaches [plain RocksDB open](../RE-009-node115-open-family-cleanup/README.md).

The failed-open path loads the Error Debug vtable at 0x648f300.
Both tables have size 24 and alignment 8. Slot +24 selects the
previously compared Debug formatter at 0x4545340. The drop entry at
+0 selects 0x4534020, which skips empty storage and otherwise jumps
through 0x64df4a0 to 0x635de30. This second window is core drop glue.

## Comparison

| Full FDE | Bytes | Raw equal | Equal outside relocations | Fields |
| --- | ---: | ---: | ---: | ---: |
| 0x4524660..0x4524adb | 1,147 | 972 | 967 / 967 | 45 |
| 0x4534020..0x4534035 | 21 | 17 | 17 / 17 | 1 |

[Records](records.json) bind the [unmodified object bodies](rebuilt.hex)
to the linked Rust functions. Only the recorded four-byte PC32, PLT32
and GOTPCREL fields are masked. The checker verifies every destination,
the four panic messages, five location records and both vtable entries.
It rejects a one-bit change at each of the 1,168 byte positions, including
masked displacements. The three RocksDB locations agree by source suffix,
line and column. The target's rocks_db.rs and owned_db_home.rs locations
differ from home.rs. Path prefixes, addresses, native implementation,
transitive relocations and whole-image identity remain outside the match.

[The build wrapper](weight.sh) sets LLVM's likely branch weight to
8192 only for the cache library. With the default weight an early probe
placed the overflow arm before allocation failure and measured 1,144
bytes. This is a code generation observation, not evidence for a node
build flag. The eight-unit build also reproduces six existing supporting
windows without new credit. Its open_cf passes a value instead of an
address in two error cleanups (MOV vs LEA at +581 and +4914).
The [four-unit control](control.json) reproduces the entire 5,661-byte
open_cf but emits a 1,142-byte caller, losing the owner reload. Neither
build establishes a matched linked chain. No credit is taken for the
core open, other unmatched helpers or snapshot compatibility.

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt). With the locked crates,
Rust 1.95.0 and native prerequisites cached, run from the repository root

```sh
p=research/work-items/RE-009-node115-evm-open
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Both profiles execute only the independent Rust fixture.
The logged builds use cached static RocksDB and Snappy, release ThinLTO,
overflow checks and jemalloc. The captured node was parsed statically.
No live database, user configuration or chain data was used.
