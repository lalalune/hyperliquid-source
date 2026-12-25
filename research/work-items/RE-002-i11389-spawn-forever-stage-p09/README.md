# RE-002 #11389: task-stage drop glue of the traced tokio_spawn_forever worker (node #115, 0x15dcfd0)

- Component ID: `foundation`, dependency `vendored-crates` (tokio 1.53.1 `CoreStage` drop glue instantiated for the first-party worker future)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source / reference: project-authored harness (MIT) in `harness/` that compiles the repository's `src/node115-base` (feature `tokio-supervision`, `worker::handoff`) with tokio 1.53.1 (features `full`), tikv-jemallocator 0.6.0, the node115-base `patch.crates-io` set, rustc 1.95.0 (59807616e 2026-04-14); one build device, `harness/base-probe.rs` (see Method)
- Claim status: observation (complete-FDE byte comparison against an independently compiled body, relocation destinations, callers) plus the inferences and unknowns below
- Scope: one window, 0x15dcfd0..0x15dd0aa (218 B), from the lead list of the vendored-crates module (its allocation label, a tokio CoreStage drop for a hyper type, was a neighbour's label, not this function)

## Question

What is the unregistered 218-byte FDE at 0x15dcfd0, and can its bytes be rebuilt from source?

## Evidence (observations, static only)

- Callers: only the two task-cell dealloc functions 0x15e4f80 and 0x15e5c60 (two rel32 sites each, normal path and landing pad). They drop the scheduler Arc at cell +0x20, call 0x15dcfd0 on cell +0x30, drop the trailer waker and owner Arc, and free 0x100 bytes with align flag 7 (0x80). Their slots sit at 0x6402d30 and 0x64026a0, the dealloc entries of the task vtables 0x6402d20 and 0x6402690. Those vtables are referenced from 0x16014c1 (multi-thread `bind_new_task` 0x1601430) and 0x15fc633 (current-thread spawn 0x15fc5c0); 0x1601430 is called only from 0x15c9d40, the traced-worker spawn of `RE-001-node115-foundation-worker`, whose caller is the traced monitor poll 0x15eccb0 (string "tokio_spawn_forever error ").
- Body: `Stage` tag at +0. Running (0): the `Measured` drop is inlined (`lock inc` of the dropped counter at +0x50 of the Metrics reached through the state Arc at stage +0x40), then 0x15dbdd0 (`drop_in_place::<Instrumented<_>>`, registered as "foundation release handoff traced task") on stage +8, then the state Arc release with a tail jump through the GOT slot 0x64dfe10 (value 0x15c33c0, `Arc<WakeState>::drop_slow`). Finished (1): `Err(JoinError::Panic(Box<dyn Any + Send>))` freed through its vtable and `_rjem_sdallocx`. The landing pad calls 0x15e7650, a 43-byte `<Box<T> as Drop>::drop` for a dyn payload.
- Every reference to 0x15c33c0 is the one GOT slot 0x64dfe10 (no direct call), including the waker drop adapter 0x15e94c0 of the wake table 0x63fb018.

## Method

`harness/src/main.rs` calls `node115_base::worker::handoff` for a plain and a traced worker, so the tokio task code for `Measured<Instrumented<Pin<Box<dyn Future<Output = ()> + Send>>>>` is instantiated in the harness crate as it is in the node's caller crate. `build.py --build` writes a scratch tree `work/i11389-sfs-src` (every `src/` entry linked, `node115-base` copied) and inserts `harness/base-probe.rs` into the copied `src/worker.rs`: a non-generic exported function that drops an `Arc<WakeState>`. It is a build device, not node source: it makes `node115-base` instantiate and export `Arc<WakeState>::drop_slow`, which the harness crate then calls through the GOT, as #115 does. The repository's `worker.rs` is not changed. The harness crate is built with 4 codegen units (dependencies 16), opt-level 3, overflow checks, ThinLTO, `-C save-temps`. The matcher (copied from `RE-002-i11389-tokio-metrics-spawn`) extracts all 362 compiled bodies of the harness crate's post-ThinLTO objects and compares every unregistered complete `.text` FDE of a compiled length, with the relocation destination rules of that packet. Two changes: `replace_registered: false` (no registered window is touched) and `register_roles: stage_drop` (other qualifying FDEs are listed in `census.json` under `also_qualified_not_registered` and left to the lists that hold them).

## Result

| Window | Bytes | Raw-equal | Function | Compiled body |
| --- | ---: | ---: | --- | --- |
| 0x15dcfd0 | 218 | 188 | `drop_in_place::<CoreStage<Measured<Instrumented<Pin<Box<dyn Future + Send>>>>>>` | harness crate, 4 codegen units |

The whole body is equal outside relocation fields (186 of 186 non-relocation bytes; 8 relocation fields, 32 bytes). Destinations: 0x15dbdd0 (PLT32), 0x15c33c0 through GOT 0x64dfe10 (twice), `_rjem_sdallocx` through GOT 0x64df4a0, 0x15e7650 (PLT32), `_Unwind_Resume` in `.plt` (twice), `core::panicking::panic_in_cleanup` through GOT 0x64df4c0. One new window, 218 B, 188 raw-equal. Two clean builds gave the same `bodies.bin` and `bodies.json` digests; `verify.py` re-derives the comparison, the destinations, three one-byte mutation rejections and the caller set {0x15e4f80, 0x15e5c60} ([offline.log](offline.log)).

Also qualifying in the same build, not registered here (they are on the foundation lists): 0x15dcde0 (338 B, drop of the traced `outer` async block, 288 raw-equal) and 0x15dc550 (419 B, plain `outer` async block, 367 raw-equal; its two Box::drop call sites resolve to the twin copies 0x15e7650 and 0x15e7680, so the one-address-per-callee rule would reject it as it stands).

## Controls (negative results kept, `build.py --controls`, raw output in offline.log)

| Probe | Harness-crate codegen units | Traced stage drop | Qualifies |
| --- | ---: | ---: | --- |
| no | 4 | 216 B (state Arc release by direct call) | no |
| yes | 3 | 218 B | yes |
| yes | 4 | 218 B | yes |
| yes | 6, 8, 16 | 249 B (Box::drop inlined in the landing pad) | no |

## Inferences

- The function is tokio drop glue for the traced `tokio_spawn_forever` worker; the `Measured`/`WakeState` model in `src/node115-base/src/worker.rs` gives its layout and drop work exactly.
- `Arc<WakeState>::drop_slow` is an instance exported by an upstream crate of the one that holds this drop glue (all its uses are GOT calls). Which `base` function instantiates it in #115 is not known; the probe stands in for it.
- The landing-pad call to 0x15e7650 depends on the partition: with few units of the instantiating crate, the `Box<dyn Any + Send>` drop keeps other callers in the unit and is not inlined into the cold pad. The 3/4-unit setting is a build device, not a claim about the node's codegen-unit count.

## Unknowns and limitations

- The original source of the exported `drop_slow` user in `base` is not identified. Exception tables (LSDA) are not compared.
- No gate is requested.

## Reproduce

```sh
make fde-index
python3 research/work-items/RE-002-i11389-spawn-forever-stage-p09/build.py --build --match   # rustc 1.95.0, offline registry
python3 research/work-items/RE-002-i11389-spawn-forever-stage-p09/build.py --controls       # optional, about 5 minutes
python3 research/work-items/RE-002-i11389-spawn-forever-stage-p09/verify.py                 # committed files + pinned binary
```

`--build` writes to `work/i11389-sfs-src`, `work/i11389-sfs-harness` and `work/i11389-sfs-target`; `--controls` to `work/i11389-sfs-ctl-target`.
