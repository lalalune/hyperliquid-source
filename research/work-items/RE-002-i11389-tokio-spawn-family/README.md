# RE-002 #11389: tokio bind_new_task and task::spawn rows reproduced with tokio's `full` feature set

- Component ID: `foundation`, dependency `vendored-crates` (tokio 1.53.1 generic task spawning, one copy per spawned future type)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source / reference: project-authored harness (MIT) in `harness/`; tokio 1.53.1 with features `["full"]`, tikv-jemallocator 0.6.0, mio 1.2.6, socket2 0.6.7, parking_lot 0.12.3, signal-hook-registry 1.4.9, bytes 1.12.2, from the offline cargo registry (lockfile `harness/Cargo.lock`, resolved with `cargo generate-lockfile --offline`); rustc 1.95.0 (59807616e 2026-04-14)
- Claim status: observation (byte comparison of complete FDEs against independently compiled bodies) plus stated inferences and unknowns
- Scope: the four partial `bind_new_task` rows (606 B) and the partial `tokio::task::spawn::spawn` row 0x16bc580 (528 B) of `RE-002-i3929-harness-same-extent-census`/`-wave2`, and, as an independent check only, 0x2abfd20 (`drop_in_place::<Option<Driver>>`, 205 B), which `RE-002-node115-rust-core-crate-drops` (3a67c8b687) registered while this packet was built. Excluded: the other eight partial `spawn` rows (511, 537, 600 and 663 B) and `spawn_blocking`, `Core::poll`, 352-byte `dealloc` (see Unknowns).

## Question

The partial `bind_new_task` rows differ from their candidates in the future size (memcpy lengths) and also in four field displacements of the scheduler handle (`[r12 + 0x220]`/`[r12 + 0x210]` in #115 against `0x190`/`0x180` in a `rt-multi-thread`-only build of tokio 1.53.1). Which tokio feature set and future shapes reproduce them?

## Method

1. Futures are layout-equivalent stand-ins: `F<N> = repr(C) (D, [u64; N])` (only drop work: an out-of-line `D::drop`) and `G<N> = repr(C) (D, D, Vec<u64>, [u64; N])` (drop glue with cleanup paths and a `Vec` niche), at the future sizes read from the #115 memcpy lengths (0x78, 0x98, 0xc0, 0xe8, 0x1f8, 0x288). Each is spawned with `tokio::spawn` inside `Runtime::enter`.
2. `build.py --build` compiles `harness/` (release, opt-level 3, overflow checks, ThinLTO, **8 codegen units**, `-C save-temps`) and extracts every function whose symbol contains `tokio` from the post-ThinLTO harness objects (420 bodies).
3. `build.py --match` compares every registered #115 window and every unregistered complete `.text` FDE of a compiled length. A partial row is replaced only if its own source stays partial and a compiled body is relocation-qualified; every relocation field must resolve in the node (PLT32 to an FDE start or `.plt`; GOTPCREL to a `.got` slot whose `R_X86_64_RELATIVE` value is a function start or a data object, or a `GLOB_DAT` of the same symbol name; PC32 into a data section; `GOTTPOFF` through the psABI IE->LE relaxation), and each compiled callee must resolve to one node address over all records (harness stand-in callees excepted).

Development builds (not committed): with `features = ["rt-multi-thread"]` the 606-byte `bind_new_task` bodies differ in exactly those four handle displacements (8 bytes); `["full"]` removes them. `F<N>` alone gives 485/533/644-byte `spawn` bodies (the closure drop is inlined); `G<N>` gives 528 bytes with the closure drop out of line. With `full` at 4 units `bind_new_task` is 227 bytes (11 copies) and `spawn` 482/485/644 bytes; with `rt-multi-thread` at 16 units `bind_new_task` is 299 bytes. Only the 8-unit build is committed.

## Result

| Window | Bytes | Raw-equal | Function | #115 future size (memcpy) | Non-relocation differences of the replaced candidate |
| --- | ---: | ---: | --- | --- | ---: |
| 0x16011d0 | 606 | 550 | `bind_new_task` | 0x288, cell 0x300 | 21 |
| 0x1601e80 | 606 | 551 | `bind_new_task` | 0x288, cell 0x300 | 21 |
| 0x1602e70 | 606 | 550 | `bind_new_task` | 0xc0, cell 0x180 | 20 |
| 0x1603340 | 606 | 550 | `bind_new_task` | 0xe8, cell 0x180 | 13 |
| 0x16bc580 | 528 | 428 | `tokio::task::spawn::spawn` | 0x1f8 | 40 |

5 windows, 2,952 bytes, all relocation-qualified, 2,629 raw-equal; 81 relocation fields; 0 rejected on a destination check; 0 callee conflicts. The same build also qualifies 0x2abfd20 (205 B, 178 raw-equal; destinations: two `Arc::drop_slow` windows, `_rjem_sdallocx`, the imported `close`), registered by another packet meanwhile and checked by `verify.py` (`confirmed_other_packet_windows`) without re-registering it. Two clean rebuilds give the same `bodies.bin` ([offline.log](offline.log)).

Corroboration from the destinations (census.json): every `bind_new_task` calls `OwnedTasks::bind_inner` 0x1600830, `context::with_scheduler` 0x5cf3a10 and `<Task<S> as Drop>::drop` 0x150d9f0, all registered tokio windows of those names, and a `drop_in_place::<Cell<F, S>>` window (0x15f3660, 0x15f1350; 0x15f0310 unregistered); `_rjem_mallocx` through its GOT slot; `memcpy` through a `GLOB_DAT` slot. The `spawn` row calls the registered `bind_new_task` window 0x16e3130 and `current_thread::Handle::spawn` 0x16e9220, takes the task id from `NEXT_ID` (.data 0x64fee40) and reads `CONTEXT` at the relaxed TLS offset -0x1130.

Controls (`verify.py`): 36 rejections of other compiled bodies of the same length (other future sizes and shapes); 15 one-byte mutations (first, middle, last non-relocation byte of each matched body) rejected; each replaced candidate is still not relocation-qualified with the recorded difference count.

## Inferences

- #115 builds tokio 1.53.1 with the I/O, time and signal drivers enabled (the `full` feature set or one with the same `driver::Handle` layout): the multi-thread `Handle` fields read by `bind_new_task` sit 0x90 bytes further than in an `rt-multi-thread`-only build. The exact feature list is not established, only the layout.
- `F<N>`/`G<N>` are layout-equivalent representatives, not the original futures. For the `spawn` row the #115 future has drop glue that is not inlined into the spawn closure drop, and the closure stores the future before the id reference, as `G<N>` does (its `Vec` niche).
- The two `bind_new_task` rows with a 0x288-byte future (0x16011d0, 0x1601e80) are equal outside relocation fields and call the same `drop_in_place::<Cell<F, S>>` (0x15f3660), but load different task vtables (PC32 at +128: 0x6402b90 against 0x6402460): two task types of the same layout.

## Unknowns and limitations

- Still partial: `spawn` rows of 537 B (0x15c96a0, 0x15c98c0, 0x15ca0b0, 0x15ca570, 0x15caed0), 600 B (0x15c8880), 663 B (0x15ca2d0, 0x15cac30) and 511 B (0x15c94a0). In #115 these keep the closure (id reference first, future at +0x10) and call the closure drop out of line; `F<N>` inlines that drop and `G<N>` reorders the closure. A third stand-in, `(D, D, D, [u64; N])`, changed the inlining of the whole harness at 8 units (482/485/614-byte `spawn`) and gave 662 bytes at 16 units; it is not committed.
- The future drop callees and original future types are not established; those fields count as relocation-qualified bytes only.
- Exception tables are not compared. No gate is requested.

## Reproduce

```sh
make fde-index
python3 research/work-items/RE-002-i11389-tokio-spawn-family/build.py --build --match   # rustc 1.95.0, offline registry
python3 research/work-items/RE-002-i11389-tokio-spawn-family/verify.py                  # committed files + pinned binary only
```

`--build` writes to `work/i11389-tspawn-target`. Raw output: [offline.log](offline.log).

Next question: which future shape keeps the spawn closure's id reference first while its drop stays out of line (the 537-byte rows)?
