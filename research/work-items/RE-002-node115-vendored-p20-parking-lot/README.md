# RE-002 node #115: parking_lot 0.12.3 RwLock exclusive slow paths (vendored-crates-p20, issue #11389)

Two complete #115 `.eh_frame` FDEs compiled from source: rustc 1.95.0, thin-LTO release, overflow checks on,
`-C save-temps` (post-LTO objects compared). Harness `harness/`: parking_lot 0.12.3, parking_lot_core 0.9.12,
smallvec 1.13.2 with its `union` feature, tikv-jemallocator 0.6.0; the program takes RwLock read and write
locks and uses a Mutex with a Condvar. `build.sh DIR` reproduces a build in about 2 minutes.

| node start | bytes | raw-equal | symbol |
|---|---|---|---|
| 0x5bb2440 | 4525 | 4291 | `parking_lot::raw_rwlock::RawRwLock::lock_exclusive_slow` (`wait_for_readers` inlined) |
| 0x5bb35f0 | 1700 | 1613 | `parking_lot::raw_rwlock::RawRwLock::unlock_exclusive_slow` |

Totals: 2 FDEs / 6,225 B / 5,904 raw-equal bytes; every byte outside relocation fields is equal.

## Observations (offline.log)
- Two builds in different directories agree; census.py selects one compiled function per FDE with equal length,
  equal bytes outside relocation fields and a consistent call graph (method of the revm and rust_decimal packets).
- 81 linked fields (callees on registered or selected windows, read-only data); each is rejected when its referent
  is shifted (16 bytes for functions, 8 for data), except 5 linked by the callee name in a registered label.
- 16 import fields resolve, through the node GOT slot or PLT stub, to the same dynamic symbol as the compiled
  reference (memcpy, syscall, sched_yield, _Unwind_Resume).
- 6 fields name the parking_lot_core statics HASHTABLE and NUM_THREADS; each lands in the zero-initialised tail of a
  load segment, one address per static, distinct statics at distinct addresses.
- 3 thread-local fields (parking_lot_core THREAD_DATA): the linker rewrote each initial-exec access to local-exec;
  `compare()` accepts only the exact named gottpoff-ie-le rewrite and all sites carry the same offset (-1240).
- Negative results: with smallvec 1.16.6 the two functions are 4803 B and 1980 B; with 1.13.2 but without `union`
  unlock_exclusive_slow is 1888 B (the inline/heap tag is stored). A probe that also used upgradable reads kept
  `wait_for_readers` out of line (lock_exclusive_slow 1604 B).

## Inferences and limits
- The `union` feature of smallvec is on somewhere in the #115 dependency graph (Cargo unifies features); this
  packet does not identify which crate enables it.
- #115 shows no upgradable-read or downgrade use that would give `wait_for_readers` a second caller; not proved.
- The node addresses of HASHTABLE and NUM_THREADS are checked for placement and consistency only; .bss holds no
  bytes to compare.

## Reproduce

    bash research/work-items/RE-002-node115-vendored-p20-parking-lot/build.sh $TMPDIR/pl3
    bash research/work-items/RE-002-node115-vendored-p20-parking-lot/build.sh $TMPDIR/pl4
    python3 research/work-items/RE-002-node115-vendored-p20-parking-lot/census.py --write $TMPDIR/pl3/target/release/deps $TMPDIR/pl4/target/release/deps
    python3 tools/run_tests.py --only tests/test_vendored_p20_parking_lot_115.py

parking_lot is MIT/Apache-2.0 licensed (PARKING-LOT-LICENSE-MIT).
