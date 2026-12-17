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
- Prior mapping: [RE-017-state-snapshot-handoff-115](../RE-017-state-snapshot-handoff-115/README.md) mapped the
  second gossip read's route (`0x5648a30` → `0x4e47ca0` → `0x4f279d0` → `0x4fc2330` → `0x59ebeb0` → builder) before
  this packet. `verify.py` re-derives the part used here (`snapshot_read`).
- Correction: the first version of this packet (commit `fd9feafea`) called the `0x59ebeb0` closure unmapped and said
  the window readers take only fixed fields. A review pointed to RE-017. The second gossip read serializes the whole
  state, as section 3 now says.

## Answer

Yes. One other thread writes engine state to disk during the window. Two other read paths can also run during it, and
one of them serializes the whole state. The writer's lock does not stay held and is not poisoned.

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
   - Gossip read `0x4fc2330` builds a snapshot of the whole state. Both of its dispatch sites, `0x4fc2450` and
     `0x4fc2577`, pass `rdx = runner+0x6b0` to `0x59ebeb0`. That function loads a thread-local pointer from
     `fs:[-0x488]`, adds 0x80 to the word at its `+0x110` and compares the sum with its second argument (`0x59ebef8`),
     which `0x4fc2330` sets to `[r14+0xb48]+0x80` (`r14` is the second word of its input tuple; the runner is the
     first). When they are equal it builds the snapshot inline.
     Otherwise it calls `0x59ea8a0` (`0x59ec10a`), which stores the context in a stack job (`0x59ea8e7`) and passes the
     callback `0x5669160` to `0x5bbfe20` (`0x59ea8ff`..`0x59ea90e`). The callback takes the context back out of the job
     (`0x566916e`) and calls the builder `0x5444fa0` (`0x56691a9`). The inline path and the builder run the same steps on
     `state = [ctx+0x450]`, which is `[runner+0xb00]`, the record the save thread reads:
     - they call `0x4e48ee0` → `0x4e36140` → `0x4e4b860` → `0x5480950`. Both the direct and the TLS-instrumented calls in
       `0x4e48ee0` and `0x4e36140` pass the state pointer on. The encoder `0x5480950` writes the key `exchange` with a
       59-entry map header (`mov edx, 0x3b` at `0x54809f6`), then `locus` with 17 entries (`0x5480a58`) and `ctx`. It
       passes the state, or addresses inside it, to the field encoders, for example `0x4d93030` (`0x5480ac7`, state)
       and `0x52f8530` (`0x5480b17`, state `+0x7c0`);
     - `0x4e36140` reads `+0x28`, and the builder reads it again for record `+0xa8`;
     - `memcpy` (GLOB_DAT slot `0x64df508`) copies `0x810` bytes from each of `+0x1200`, `+0x1b08` and `+0x2410` into
       a `0x1830`-byte allocation, and the result is a `0xb0`-byte record.

     Inference: the thread-local pointer is the current rayon worker and `[r14+0xb48]` a thread pool, so the scheduled
     form runs the builder on a worker of that pool and waits for it.

Consequence: while the writer ran, every reader was blocked by the exclusive lock. After the panic, the first save tick
reads the record as the panic left it. Each later tick in the window does the same, and each rewrites
`visor_abci_state.json` and appends one line to the hourly log. The save thread and gossip read `0x4fc0160` take fixed
fields only: the five record fields above and 24 bytes at `+0x10..+0x28`. Gossip read `0x4fc2330` takes much more. If
the handler reaches it during the window, it serializes the whole state the panic left: the encoder output, the three
copied `0x810`-byte ranges and height `+0x28`. This packet does not trace what the handler then does with the snapshot,
or whether the scheduled form finds a rayon worker after the panic.

## Reproduce

From the repository root (Python 3.12.3, Capstone 5.0.7):

```
python3 research/work-items/RE-008-node115-panic-window-readers/verify.py
```

It recomputes every fact, compares the result with [records.json](records.json) and runs the controls. Run time is about 40 s; peak RSS is about 7 GB.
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
| snapshot copy length `0x810` → `0x800` at `0x5445058` | rejected by the snapshot witness |
| `exchange` key byte changed at `0x458fcf` | rejected: the encoder's key literal no longer matches |
| builder state load `+0x450` → `+0x458` at `0x544503a` | rejected by the snapshot witness |
| plant the panic-hook setter message in `.comment` | `panic_hook_setter_message_present` changes |
| flip one byte of the ELF | rejected by the SHA-256 check |

## Limitations and next step

- The census finds accesses that use a `+0x6a8` displacement from the runner base and touch the `+0xb40` flag. A path
  that reaches the lock through a pre-offset `&RwLock`, or skips the profiled wrapper, would be missed.
- Not established: whether the pollers run `0x5a6cbc0` or `0x5a6d760` again after the driver thread is spawned, and when
  the gossip tasks run. The tokio task identity of words `0x6449600` and `0x6449790` is inferred, not traced.
- The snapshot route's register-flow checks are linear: no instruction inside the listed segments writes the register
  carrying the context or state. They rely on the witnessed branches, not on a full CFG. The encoder's 59 field
  encoders are not followed here.
- Resolved by [RE-008-node115-apply-block-height-order](../RE-008-node115-apply-block-height-order/README.md): the
  panicking block has already changed the record. The begin step `0x5483850`, called at `0x5a04fe9` before the action
  dispatch, writes `height + 1` to `+0x28` and, when the block time is later, the block time to `+0x60` of the live
  record in place ([RE-008-height-advance-115](../RE-008-height-advance-115/README.md) first mapped the height store).
  So the save ticks in the window persist the height and time of a block that never completed. (The first version of
  that packet, `40ef47fa6e`, answered the opposite; review findings 1 to 6 corrected it.)
- Next bounded step: trace what the gossip handler does with a `0x4fc2330` snapshot taken during the window.
