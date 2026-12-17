# RE-008: who can read or persist the slow ABCI engine during node #115's panic-to-exit window

- Component ID: `staking` (issue #3928). This answers the open item of
  [RE-008-node115-panic-exit-paths](../RE-008-node115-panic-exit-paths/README.md): after the link-staking writer panics,
  the process keeps running for at least 20 s before `exit(1)`. Which other threads can read or persist the state that
  the panicking writer left behind during that window?
- Target: node #115 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The imported `Image` checks the size and the digest.
- Claim status: instruction bytes, relocations, FDE extents, LSDA call-site rows, Location records, string bytes and
  reference censuses are observations. "Runner", "engine", "save thread", "gossip handler", "parking_lot RwLock",
  "writer bit", "reader count", "poisoning" and "tokio task" are inferred labels. The binary was not executed.
- Reused code: `Image`, `refs_many`, `row_class` and `location` are imported from
  [RE-008-node115-link-staking-second-write-exits/verify.py](../RE-008-node115-link-staking-second-write-exits/verify.py).

## Answer

Yes. One other thread writes engine state to disk during the window. Two other read paths can also run during it. The
writer's lock does not stay held and is not poisoned.

1. **The writer's lock is released by unwinding.** The write wrapper `0x4fcac10` takes the runner lock word at `+0x6a8`
   exclusively. It swaps 0 for 8 with `lock cmpxchg` at `0x4fcac88` or `0x4fcad3c`, and both paths store the lock address
   at `[rsp+0x10]`. It passes the engine pointer `runner+0x6b0` in `rcx` to `0x59ec200` at `0x4fcae48`. The callees of that
   call run the rayon job and re-raise its panic (`RE-008-node115-panic-exit-paths`, section 2). The LSDA row that covers
   the call is a cleanup row with landing pad `0x4fcb086`. The pad swaps 8 back to 0, or calls the unlock slow path through
   slot `0x64e1000` (`0x5bb35f0`) when other bits are set. It then calls `_Unwind_Resume` through the `.plt` stub
   `0x63f0a50` (JUMP_SLOT `0x64ee178`). The thread-main catch is above this frame, so phase 2 runs the pad. Both slow paths
   cite `parking_lot/src/raw_rwlock.rs` and `parking_lot_core` Locations. No poison state appears: the shared fast path
   (`0x4fc47d3..0x4fc4803`) tests only bit 8 and reader-count overflow (`cmp rax, -0x10`), then adds 0x10. The std
   panic-hook setter message `cannot modify the panic hook from a panicking thread` is not in the file. Inference: no
   custom hook is installed, so the default hook prints and returns and unwinding starts at once.
2. **Every function that addresses this lock layout.** The census covers FDEs whose decoded instructions use both `+0x6a8`
   and `+0xb40` from a non-stack base register. Each wrapper found reads the profile flag byte at `+0xb40` with `movzx`.
   Eight functions match: one exclusive acquirer, six shared acquirers and the constructor `0x5649680`, which has no
   lock-prefixed instruction. All reference sets are complete (rel32, RIP-relative, RELATIVE words and uses of those words).

| Wrapper | Acquire | Caller chain | Root | During the window |
| --- | --- | --- | --- | --- |
| `0x4fcac10` | exclusive (2 sites) | `0x4f152a0` ← `0x4e47900` ← `0x5a34f0d` | driver `0x5a34440` (vtable `0x64b8a00`) | no, this thread unwound |
| `0x4fc3490` | shared | `0x4f21a90` ← `0x4e46b50` ← `0x5647720` ← `0x5a34472` | the same driver body | no |
| `0x4fc4770` | shared | `0x4f253f0` ← `0x4e47060` ← `0x5648400` ← `0x5a396c4` | `0x5a39630`, thread `node save visor_abci_state` | yes, once per 5 s cycle |
| `0x4fc0160` | shared | `0x4f24a80` ← `0x4e44fd0` ← `0x5649060` ← `0x2acebc4` | gossip connection handler `0x2accee0` | when it runs (inference) |
| `0x4fc2330` | shared | `0x4f279d0` ← `0x4e47ca0` ← `0x5648a30` ← `0x2ace996` | the same handler | when it runs (inference) |
| `0x4fc2f30` | shared | `0x4f11000` ← `0x4e462b0` ← `0x5649df0` ← slot `0x64ebca0` call `0x5a6cbfc` | driver start `0x5a6cbc0`, slot `0x64e7458`, pollers | not established |
| `0x4fc99a0` | shared | `0x4f2a840` ← `0x4e45700` ← `0x5647da0` ← `0x5a6d8fc` | `0x5a6d760`, slot `0x64e7450`, pollers | not established |

The handler `0x2accee0` cites `handle_node_connection`, `got tcp greeting` and `closing gossip stream`. Its two callers,
`0x2b1d9a0` and `0x2b26920`, have no direct caller. They appear only as words `0x6449600` and `0x6449790`, which are
loaded at `0x2cd113e` and `0x2cd1a3e`. The pollers are `0x2aeaef0` and `0x2cb6500`.

3. **What the window readers take.**
   - Save thread. `0x4fc4770` loads the engine record pointer at `runner+0xb00` (`0x4fc48aa`) and reads `+0x10..+0x20`,
     `+0x28`, `+0x10e8..+0x10f8`, `+0x60` and `+0x68`. [RE-012-node115-visor-state-read](../RE-012-node115-visor-state-read/README.md)
     maps these reads to `initial_height`, `hardfork_version`, `height`, `scheduled_freeze_height` and `consensus_time`.
     `wall_clock_time` is a UTC sample. The loop `0x5a39630` calls the read (`0x5a396c4`), builds the path (`0x5942870`),
     writes the file (`0x50de010`) and calls the line writer (`0x4e3fe00`). It then sets `r14d = 5` (`0x5a39720`), sleeps
     with `call rbp` (`0x5a3976a`), where `rbp` is loaded from the `clock_nanosleep` GLOB_DAT slot `0x64e11e8` at
     `0x5a3969f`, and jumps back to `0x5a396b0` (`0x5a39740`). [RE-008-visor-abci-states-log-115](../RE-008-visor-abci-states-log-115/README.md)
     binds these writes to `hyperliquid_data/visor_abci_state.json` and the hourly `visor_abci_states` log. The closure
     vtable `0x64b8b18` = {`0x5a5a230`, 8, 8, `0x5a39630`} is loaded only in the two pollers. Those functions also hold the
     only references to the 26-byte thread name at `0x93b0b6`, and each spawns through slot `0x64e1750` (`0x15d63c0`).
   - Gossip read `0x4fc0160` loads the same record pointer (`0x4fc02b3`) and copies 24 bytes from `+0x10..+0x28`.
   - Gossip read `0x4fc2330` passes `&engine` (`runner+0x6b0`, `0x4fc2439`) to `0x59ebeb0` (`0x4fc2450`). The closure it
     runs is not mapped here.

Consequence: while the writer ran, every reader was blocked by the exclusive lock. After the panic, the first save tick
reads the record as the panic left it. Each later tick in the window does the same, and each rewrites
`visor_abci_state.json` and appends one line to the hourly log. The mapped readers take only fixed fields: the five record
fields above and 24 bytes at `+0x10..+0x28`. The `0x59ebeb0` closure is the one unmapped read.

## Reproduce

From the repository root (Python 3.12.3, Capstone 5.0.7):

```
python3 research/work-items/RE-008-node115-panic-window-readers/verify.py
```

It recomputes every fact, compares the result with [records.json](records.json) and runs the controls. Run time is about 30 s.
`--write` regenerates `records.json`. [offline.log](offline.log) is the recorded run.

## Controls

Each mutated image goes through the full analysis. A control must raise or change the result.

| Control | Effect |
| --- | --- |
| NOP the pad's release `lock cmpxchg` at `0x4fcb095` | rejected by the writer witness |
| zero the landing pad of LSDA row `0x4fcae3e` | rejected: the call's row becomes `none` |
| plant `call 0x5648400` at `0x4fcb10d` | reference sets change |
| move one `+0xb20` flag read at `0x4fcb5b0` to `+0xb40` | census changes |
| sleep 5 → 6 at `0x5a39720` | rejected by the loop witness |
| plant the panic-hook setter message in `.comment` | `panic_hook_setter_message_present` changes |
| flip one byte of the ELF | rejected by the SHA-256 check |

## Limitations and next step

- The census finds accesses that use a `+0x6a8` displacement from the runner base and touch the `+0xb40` flag. A path
  that reaches the lock through a pre-offset `&RwLock`, or skips the profiled wrapper, would be missed.
- Not established: whether the pollers run `0x5a6cbc0` or `0x5a6d760` again after the driver thread is spawned, and when
  the gossip tasks run. The tokio task identity of words `0x6449600` and `0x6449790` is inferred, not traced.
- Not established: whether the panicking block had already changed `height` (`+0x28`) or `consensus_time` (`+0x60`) in
  the engine record before the staking action panicked. That also depends on whether the apply step writes the record in
  place. If it does, the persisted file reports a block that never completed.
- Next bounded step: in the rayon closure `0x5443930`, find the stores to record `+0x28` and `+0x60`, and order them
  against the action dispatch that reaches the link-staking writer.
