# RE-002 #11389: spawn-closure drop glue of the metrics-instrumented worker futures of node #115

- Component ID: `foundation`, dependency `vendored-crates` (tokio 1.53.1 `spawn_inner` closure drop glue, one copy per spawned future type)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source / reference: project-authored harness (MIT) in `harness/`: tokio 1.53.1 (features `full`), tikv-jemallocator 0.6.0 and the offline registry of the box; tracing 0.1.41 and tracing-core 0.1.36 from the repository's vendored copies (`src/node115-base/vendor/tracing-0.1.41`, `src/node115-db/vendor/tracing-core-0.1.36`); the metrics wrapper is a layout stand-in in `harness/mstub` (not the upstream crate's source); rustc 1.95.0 (59807616e 2026-04-14)
- Claim status: observation (byte comparison of complete FDEs against independently compiled bodies, caller sets) plus stated inferences and unknowns
- Scope: the three drop-glue FDEs reached only from the supervised-worker spawns 0x15c8d30 (plain) and 0x15c9d40 (traced) of `RE-001-node115-foundation-worker`. Excluded: the two spawn functions themselves (negative result below).

## Question

The spawn rows still unidentified after `RE-002-i11389-tokio-spawn-async` include 0x15c9d40 (872 B). What does it spawn, and which of its tokio helpers can be reproduced?

## Evidence

- `RE-001-node115-foundation-worker` lists 0x15c9d40 as the traced-worker spawn and 0x15c8d30 as the plain-worker spawn (called from the monitor polls 0x15eccb0 at 0x15ece95 and 0x15ec6e0 at 0x15ec8ac). Both are `tokio::task::spawn::spawn` shapes: `Id::next` loop on 0x64e16c0, `CONTEXT` at TLS -0x1130, scheduler `bind_new_task` 0x1601430 / 0x1600ce0 (registered tokio windows) and `current_thread::Handle::spawn`.
- The drop glue gives the future layout. 0x15bd620 (plain, 211 B): `lock incq 0x50(*(*(fut+0x20))+0x30)` (state Arc at future +0x20, Metrics Arc at state data +0x20, counter at Metrics data +0x40), then the `Box<dyn Future>` at future +0 is dropped through its vtable and `_rjem_sdallocx`, then the state Arc is released (`Arc::drop_slow` through the GOT, resolving to 0x15c33c0, registered as foundation "release wake state"). 0x15be640 and 0x15bd8f0 (traced, 94 B each): the same counter increment with the state Arc at future +0x38, then `call 0x15bc3f0` (registered `drop_in_place::<tracing::Instrumented<_>>`) on the future at +0, then the Arc release. The future is therefore the wrapper `{ task, state: Arc<WakeState>, .. }` around `Pin<Box<dyn Future>>` (plain, 0x28 B) or `tracing::Instrumented` of it (traced, 0x50 B), as modelled by `src/node115-base/src/worker.rs` (`Measured`).
- Callers (`verify.py`, Capstone-confirmed rel32 sites): 0x15bd620 only from 0x15c8d30 (4 sites); 0x15be640 only from 0x15c9d40 (landing pad at 0x15ca02d, closure at rsp+0x10); 0x15bd8f0 only from 0x15c9d40 (0x15ca076, the moved copy at rsp+0xe0).

## Method

`harness/` spawns `Measured { task, polled, last, state, pin: PhantomPinned }` (stand-in in `mstub`, a separate crate so that `Arc<WakeState>::drop_slow` is called through the GOT) for a boxed task and for its `tracing::Instrumented`. The workspace builds the same `src/main.rs` as two binaries: `hl_tsmeas_bin` with 8 codegen units and `hl_tsmeas4_bin` with 4 (per-package profile override). `build.py --build --match` (the spawn-async matcher, extended to several binaries: each body keeps its binary and codegen-unit count) extracts 207 tokio/tracing/stand-in bodies from the post-ThinLTO objects and compares every registered #115 window and every unregistered complete `.text` FDE of a compiled length; replacement/new-window rules, relocation destination checks and the one-address-per-callee rule are those of the spawn-family README.

## Result

| Window | Bytes | Raw-equal | Function | Matched body |
| --- | ---: | ---: | --- | --- |
| 0x15bd620 | 211 | 187 | `drop_in_place::<spawn_inner<Measured<Pin<Box<dyn Future>>>>::{closure}>` | 8 codegen units |
| 0x15bd8f0 | 94 | 74 | same, traced wrapper `Measured<Instrumented<..>>` | 4 codegen units |
| 0x15be640 | 94 | 74 | same, traced wrapper (second node copy) | 4 codegen units |

3 new windows, 399 bytes, all relocation-qualified, 335 raw-equal; 16 relocation fields, 0 destination rejections, 0 callee conflicts. Two clean rebuilds give the same `bodies.bin` and `bodies.json` ([offline.log](offline.log)). Controls (`verify.py`): 9 one-byte mutations rejected; caller sets above; the matched bodies are the only compiled bodies of 211 and 94 bytes, so there is no other same-length body to reject.

## Inferences

- The plain-worker wrapper is `!Unpin`: with the same stand-in without `PhantomPinned` the closure drop compiles to 201 B (the state pointer kept in a callee-saved register across the task drop instead of reloaded from `[rbx]`), not the 211 B #115 body ([offline.log](offline.log)). The traced 94 B body is the same either way, so it does not decide this.
- One codegen-unit count reproduces only part of the set: at 8 units the traced closure drop inlines `drop_in_place::<Instrumented<_>>` (210 B), at 2 or 4 units the plain closure drop is not emitted out of line, at 3 units it is 175 B, and at 5, 6, 7, 10, 12 and 16 units the shapes are those of 8 (sweep in development, not committed). Which partition #115 used for the crate that instantiates these spawns is not determined; the two counts are a build device, not a claim about the node's setting.
- 0x15bd8f0 and 0x15be640 are equal outside relocation fields and both qualify against the one compiled closure drop; #115 keeps two copies, presumably for two drop-glue types with the wrapper at offset 0 (the `spawn_inner` closure and a type that holds it), which this harness does not separate.

## Unknowns and limitations (negative results kept)

- The spawn functions themselves do not match: 0x15c8d30 is 446 B against compiled 590 B (8 units) / 552 B (4 units); 0x15c9d40 is 872 B against 710 B / 831 B. #115 copies the future from the argument pointer directly into the scheduler call (two copies of the future, frame 0x78 in 0x15c8d30), where the compiled bodies move it through the `with_current` closure (four copies), and 0x15c9d40 inlines the closure drop on the `NoContext` path while the compiled bodies call it. Incremental compilation (787/593 B) and `-Zinline-mir=no` (spawn not emitted as one function) do not reproduce it either.
- `%r15` retention in the 537-byte spawn rows (time-boxed, see `RE-002-i11389-tokio-spawn-async`): rustc 1.95.0 still rematerialises the closure-future address with `leaq` (522 B) at 256 codegen units and at 8 units with `debug = 1` (at 1 unit the 0x98 instance is not emitted as its own function), so debuginfo is excluded as a cause; unresolved.
- The wrapper's upstream crate and version are not identified (the stand-in reproduces layout and drop work only); the tokio `Core`, `Harness` and `Cell` instances for these futures compiled here do not qualify against #115 windows. Exception tables are not compared. No gate is requested.

## Reproduce

```sh
make fde-index
python3 research/work-items/RE-002-i11389-tokio-metrics-spawn/build.py --build --match   # rustc 1.95.0, offline registry
python3 research/work-items/RE-002-i11389-tokio-metrics-spawn/verify.py                  # committed files + pinned binary only (Capstone)
```

`--build` writes to `work/i11389-tsmeas-target`. Raw output: [offline.log](offline.log). Next question: why #115 elides the `with_current` closure moves for these small futures (446/872 B spawn rows).
