# RE-002 #11389 · Tokio task core for a 232-byte spawned future and a boxed dyn future (partial)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Vendored-crates part 1 (issue #11389, earlier #3929). No gate change.

This packet registers **10 relocation-qualified windows, 5,087 bytes** (4,334 raw-equal bytes; no window is raw-equal
in full). Eight are tokio 1.53.1 task functions for one spawned future of 232 bytes (task stage 0xf0); two are the spawn path for a
`Pin<Box<dyn Future<Output = ()> + Send>>` (the future travels in two registers, data pointer and vtable). Owner:
foundation, dependency `vendored-crates` (tokio), as for the other tokio task windows in the registry.

| #115 | bytes | function |
|---|---|---|
| 0x15ff400 | 395 | `Core::set_stage` |
| 0x15fe460 | 234 | `Core::poll` |
| 0x147ef70 | 904 | `Harness::poll`, current_thread scheduler |
| 0x147fb70 | 937 | `Harness::poll`, multi_thread scheduler |
| 0x1474e50 | 334 | `Harness::try_read_output` |
| 0x15ba640 | 715 | `drop_in_place` of the `spawn_inner` future |
| 0x15efec0 | 350 | `drop_in_place` of the task `Cell`, current_thread `Handle` |
| 0x15f0310 | 350 | `drop_in_place` of the task `Cell`, multi_thread `Handle` |
| 0x15ca9e0 | 586 | `tokio::task::spawn::spawn_inner`, boxed dyn future |
| 0x15e6260 | 282 | current_thread `Handle::spawn`, boxed dyn future |

## Source

`harness/` is the probe of `RE-001-node115-tokio-infallible-drops` (`probe.rs`, `carrier.rs`, MIT)
as a cargo project: an async job that awaits a `oneshot::Receiver<String>`, then a nested `sleep`, then
panics, so its output type is uninhabited. `main.rs` also passes a boxed `later(3)` future as
`Pin<Box<dyn Future<Output = ()> + Send>>` to a never-inlined `execute` that calls `tokio::task::spawn`. tokio 1.53.1 with `features = ["full"]`, tikv-jemallocator 0.6.0,
rustc 1.95.0, release, ThinLTO, 16 codegen units, overflow checks on, `CARGO_INCREMENTAL=0`.

The job is a **layout representative**: the #115 future type is not named. Labels carry the probe symbol and a
note that says so.

## Observations (offline.log)

- `match.py` (the matcher of the other p01 packets, extended here for local-exec TLS) scans every #115 FDE not covered by another window and
  accepts a rebuilt body only with the same length, equal bytes outside relocation fields and consistent
  relocation targets. All 10 windows pass. References: 96 callees equal, 10 differ, 18 not in the build (allocator
  and unwind imports), 20 data equal, 3 imports equal (full counts in offline.log).
- The two Harness::poll bodies reach the tokio context thread-local with local-exec TLS (R_X86_64_TPOFF32, an fs:
  displacement). This packet's match.py accepts that relocation kind only when every such field that names the same
  symbol and addend holds the same #115 displacement (local_exec_consistent, checked again in verify). The
  displacement is a link-time layout value and is not compared with anything else.
- The future drop 0x15f5e00 called by both `Cell` drops is callee-equal with the probe job's drop, so the
  #115 future has the probe's drop shape, not only its size.
- Control: tokio features `rt-multi-thread`, `sync`, `time` instead of `full` give the same
  10 windows with 13 differing callees instead of 10. Here the feature set changes only callees.

## Unknowns

- The #115 232-byte future's source type and its spawning site.
- The boxed spawn path: in #115 the only caller of 0x15ca9e0 is the first-party function 0x15d6ef0; which futures it
  boxes is not established. The multi_thread counterpart 0x1600f50 (631 B) has no candidate in this build.
- The `raw::dealloc` pair 0x15e3f00/0x15e55f0 (339 B): this build has 372 B bodies (near.py 0.954). Not registered.

## Reproduce

```sh
bash research/work-items/RE-002-i3929-p01-tokio-task-core/regen.sh > offline.new.log
python3 tools/run_tests.py --only tests/test_i3929_p01_packets_115.py
(cd research/work-items/RE-002-i3929-p01-tokio-task-core && sha256sum -c MANIFEST.sha256)
```

`regen.sh` is the exact script behind `offline.log` (paths below $TMPDIR are printed as $TMPDIR). It rebuilds,
regenerates census.json and bodies.bin, runs the control, registers and runs the overlap check.
