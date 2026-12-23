# RE-002 #11389 · Tokio raw::dealloc pair with an out-of-line Box<dyn Any + Send> release, CoreStage drop, bind_new_task (partial)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Vendored-crates part 1 (issue #11389, earlier #3929). No gate change.

This packet registers **4 relocation-qualified windows, 1,440 bytes** (1,272 raw-equal bytes; no window is raw-equal
in full, because each has relocation fields). Owner: foundation, dependency `vendored-crates` (tokio 1.53.1), as for the
other tokio task windows in the registry.

| #115 | bytes | function |
|---|---|---|
| 0x15e3f00 | 339 | `tokio::runtime::task::raw::dealloc`, multi_thread scheduler (slot 0x64dfdc8) |
| 0x15e55f0 | 339 | `tokio::runtime::task::raw::dealloc`, current_thread scheduler (slot 0x64dfdb8) |
| 0x15d9ae0 | 131 | `drop_in_place` of the task `CoreStage`, uninhabited output |
| 0x1600f50 | 631 | multi_thread `Handle::bind_new_task` |

## Source

`harness/` is the harness of `RE-002-i3929-p01-tokio-task-core` (itself the probe of
`RE-001-node115-tokio-infallible-drops`, MIT) with two changes:

1. `main.rs` adds a never-inlined `panic_payload(e: tokio::task::JoinError)` that calls `into_panic()`. This
   instantiates `<Box<dyn Any + Send> as Drop>::drop` in the probe crate.
2. `Cargo.toml` adds `[profile.release.package.probe] codegen-units = 4`. The rest of the dependency graph keeps 16 units.

tokio 1.53.1 with `features = ["full"]`, tikv-jemallocator 0.6.0, rustc 1.95.0, release, ThinLTO, overflow checks on,
`CARGO_INCREMENTAL=0`. `match.py` is the matcher of the other p01 packets (copied unchanged from the task-core packet).

The job future is a **layout representative**: the #115 future type is not named. Labels say so.

## Observations (offline.log)

- In #115 the two 339-byte `dealloc` bodies differ from the registered 372-byte pair 0x146e210 and 0x146e760 only in the
  unwind cleanup after the panic payload's drop: they call the 43-byte `<Box<dyn Any + Send> as Drop>::drop` at 0x15e7650,
  where the 372-byte pair inlines it. The rebuilt bodies have the same length, equal bytes outside the 14 relocation
  fields, and consistent relocation targets: job drop 0x15df5d0, Box release 0x15e7650, stage drop 0x15d9ae0, Trailer
  drop 0x15ded90 (all callee-equal), and the allocator, panic_in_cleanup and _Unwind_Resume imports.
- Reachability: the pair is referenced only from the task vtables at 0x64022d0 (multi_thread, loaded by 0x1603340) and
  0x6402500 (current_thread, loaded by `Cell::new` 0x15fc340). Both spawn chains go up through 0x15ca570 to the
  first-party task exit watcher launch 0x15d60b0, so the future is a first-party type.
- 0x1600f50 `bind_new_task`: 2 callees differ (`OwnedTasks::bind_inner` 0x1600830 and `context::with_scheduler`). Both
  are monomorphs over the future type, so the window is relocation-qualified only. The other 6 callees are equal.
- Negative controls (offline.log): probe codegen units 3, 5, 6 and 16 give 372-byte (0x174) `dealloc` bodies. Removing
  `panic_payload` at 4 units also gives 372 bytes. Only the committed configuration gives 339 bytes (0x153).
- References in total: 28 callees equal, 2 differ, 8 not in the build (allocator and unwind imports), 1 data equal,
  4 data not in the build.

## Unknowns

- The real #115 future type and its spawn site are not named. The 4 units only reproduce the partition in which tokio's
  dealloc keeps the Box release out of line. They are not claimed to be the node's real codegen-unit layout.

## Reproduce

```sh
bash research/work-items/RE-002-i3929-p01-tokio-dealloc-cleanup/regen.sh > work/td.log
diff <(grep -v Finished work/td.log) <(grep -v Finished research/work-items/RE-002-i3929-p01-tokio-dealloc-cleanup/offline.log)
python3 research/work-items/RE-002-i3929-p01-tokio-dealloc-cleanup/match.py --packet research/work-items/RE-002-i3929-p01-tokio-dealloc-cleanup
python3 tools/run_tests.py --only tests/test_i3929_p01_packets_115.py
```
