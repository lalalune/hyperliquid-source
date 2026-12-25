# RE-009 (#3923) rayon Chain collect: drive_unindexed, join closure, StackJob execute and run_inline

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static only.

## Result (check.log)

| Target | Function | Bytes | Outside relocations | CFI | LSDA |
|---|---|---:|---:|---|---|
| 0x35c4d00..0x35c4ea7 | rayon_core 1.12.1 StackJob<L, F, LinkedList<Vec<T>>>::run_inline | 423 | 375/375, 12 fields | 33/33 rows | 52 bytes raw-equal |
| 0x35cf520..0x35cfa05 | rayon_core 1.12.1 join_context::{{closure}} (the Chain join) | 1,253 | 1,129/1,129, 31 fields | 43/43 rows | 96 bytes raw-equal |
| 0x3718110..0x371841d | rayon_core 1.12.1 <StackJob<SpinLatch, F, R> as Job>::execute (job b) | 781 | 709/709, 18 fields | 36/36 rows | 60 bytes raw-equal |
| 0x44ec310..0x44ec402 | rayon 1.10.0 <Chain<A, B> as ParallelIterator>::drive_unindexed | 242 | 234/234, 2 fields | 11/11 rows | none in either |

4 windows, 2,699 bytes; 2,458 raw-equal (377 + 1,137 + 710 + 234), every other byte inside a relocation field.
Panic locations (rayon-core job.rs, latch.rs, sleep/counters.rs and the others listed in check.log) have equal
crate directory, file, line and column; their path pointer and length are masked. Thread-local offsets
(R_X86_64_TPOFF32, worker-thread TLS) are masked and not compared. The join closure stores the address of the
execute function 0x3718110 (lea), which is the execute window of this packet.

## Observations

- The job function reads an Option<closure> (slice pointer, slice length, two consumer words), unwraps it
  (job.rs:102:32), computes a fresh LengthSplitter from current_num_threads (TLS worker via 0x5bbd780, else
  global_registry through GOT 0x64e4e70; splits = max(threads, len == usize::MAX)), calls the rayon helper
  0x3ebf010 with min 1, then drops the JobResult: Ok walks a LinkedList of Vec nodes (0x28-byte nodes, 22-byte
  elements, sdallocx), Panic drops a Box<dyn Any>. So the closure runs a whole bridge, not a split half: that is
  rayon's Chain::drive_unindexed, whose join runs b.drive_unindexed(right) as job b.
- probe/src/main.rs builds a.par_iter().chain(b.par_iter()).map(f).filter_map(g).collect::<Vec<Tagged>>() with
  Tagged = ([u8; 20], u8, bool) (22 bytes, rows.rs from RE-002-node115-rayon-bridge-jobs). A probe run with
  chain().filter().filter_map() gave the same 423-byte body; chain().filter_map() alone gave 398 bytes (one
  consumer word); those runs are not part of this packet. What the two consumer words and the 22-byte element are
  in node code is not established: the type arguments are layout stand-ins.
- 0x44ec310 is called once, from 0x3d9dda0 (774 bytes, an alloc in_place_collect / Vec collect instance on the
  rust-alloc part list, not compared here); it joins through in_worker 0x3b91740 (registered, 170 bytes, equal size).
- Callers of 0x35c4d00 in #115: 0x35cf87c (not registered) and 0x3b8d393 inside 0x3b8d020 (registered as the differing-callee
  copy node115-dcopy-3b8d020 of the abci begin-block join 0x59dd7b0).
- Callees: helper 0x3ebf010 (689 bytes; this build's helper is 794 bytes, not claimed), JobResult drop 0x36d9ff0
  (305 bytes, equal size to this build's drop_in_place<UnsafeCell<JobResult<LinkedList<Vec<Tagged>>>>>; already
  registered as node115-list-node-strides-36d9ff0).

## Build

probe/ is the RE-002-node115-rayon-bridge-jobs crate setup (rayon 1.10.0, rayon-core 1.12.1, crossbeam-deque 0.8.5,
the same jemalloc ABI shim and vendored paths), opt-level 3, overflow checks, ThinLTO, 16 codegen units,
-C save-temps; check.py compares the post-LTO objects. Owner: rayon-core library code, component foundation,
dependency vendored-crates, as for the other rayon job windows of RE-002-node115-rayon-bridge-jobs. 0x35cf520 and
0x3718110 were on the vendored-crates-p15 part list and 0x44ec310 on abci-p03; they are registered here because
the same probe build reproduces them.

## Reproduce from repository root

    d=research/work-items/RE-009-i3923-rayon-chain-run-inline-115
    python3 -B $d/check.py | diff - $d/check.log
    python3 -B $d/check.py --write   # rewrites bodies.bin and records.json
    cd $d && sha256sum -c MANIFEST.sha256

offline.log records the commands and outputs behind these numbers.
