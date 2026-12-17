# RE-008: Where does a caught link-staking panic end up in node #115?

- Component ID: `staking` (issue #3928). This follows up the unwind roots of the link-staking
  writer `0x3ce1080` found in `RE-008-node115-link-staking-second-write-exits` (22e4203a9).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 bytes).
- Source commit: repository base `5f80b1e6a`. No reference source was used.
- Claim status:
  - Observations: reference sets, instruction witnesses, LSDA call-site rows, relocations,
    vtable words, strings and panic locations. `verify.py` re-derives all of them.
  - Inferences from layout, strings and source locations: role names (tokio RawTask vtable,
    rayon `StackJob::execute`/`in_worker_cold`/`in_worker_cross`, `thread_spawn_forever`,
    `lang_start_internal`) and exit statuses.
- Scope: what happens after each of the three roots where the writer's unwinding stops:
  - the tokio blocking-task poll `0x2b1df60`;
  - the rayon job frames `0x565dd80` and `0x56696e0`;
  - the trait-object roots `0x64b8a18` and `0x64471b8`.

  Excluded: what the writer mutated before panicking, other threads' view of shared state
  during the exit window, runtime behaviour and execution of the binary.
- Builds on:
  - `RE-008-join-initial-state-await-115`: the await side of `initial_slow_state_for_join`
    and the `startup.rs:337:49` panic.
  - `RE-012-worker-completion-115`: `thread_spawn_forever` completion → oneshot → receiver →
    delay → imported `exit(1)`, and the conditions on that exit.

  This packet re-checks the edges it relies on. It adds:
  - the catch rows;
  - the rayon re-raise;
  - the identity of the two trait-object roots;
  - the std thread-main catch;
  - the complete no-catch chain from the startup future to `main`.

## Answer

No route resumes block application on the panicking thread with the mutated exchange state.
The startup route exits with status 101. Each of the two thread roots ends its own thread,
which hands the process to the conditional `exit(1)` path of `RE-012-worker-completion-115`.

That exit is not immediate. The crasher waits a further 20.0 s after its diagnostic, so the
rest of the process keeps running for at least that long after the thread dies.

### 1. Startup blocking task (`0x2b1df60`)

tokio's poll catches the closure call `0x2b1e3ee` (→ `0x2774590`) in a catch-all row, with
landing pad `0x2b1f26b`. Its RawTask vtable is `0x6449fb0`:

| Slot | Target |
| --- | --- |
| poll | `0x2b1df60` |
| schedule | `0x2b2d620` |
| dealloc | `0x2b2d0d0` |
| `try_read_output` | `0x2b16700` |
| `drop_join_handle_slow` | `0x2b18da0` |
| `drop_abort_handle` | `0x2b181b0` |
| shutdown | `0x2b2ddc0` |

The vtable is referenced only at `0x2b3ac57`, in `0x2b3aba0`. That function has one caller, the
startup future `0x2b41b70` (`0x2b4261c`). The future polls the handle through `0x2e4aae0`'s
`call [rax+0x18]`, so a panic arrives as `Err(JoinError)`. As the earlier packet found, that
`Err` reaches `Result::unwrap` at `node/src/startup.rs:337:49` (`0x2b42c30`).

**New:** that second panic unwinds through 14 direct-call edges. Every row is cleanup, none or
no-LSDA, and every function on the way has a complete reference set:

`0x2b41b70` → `0x2af0660`/`0x2cbbbe0` → `0x2aeaef0`/`0x2cb6500` → `0x2ae41e0`/`0x2cde430`
(and `0x2b404b0` → `0x24535c0`) → `0x2ae1690` → Rust `main` `0x2cd8370` (no LSDA).

- `0x2cd8370` has one reference, C `main` `0x2cef8f0`. C `main` passes it to
  `lang_start_internal` `0x5c99970` (slot `0x64e6c30`).
- `lang_start_internal` holds `mov ebx,0x65` (101) at `0x5c99f92`.
- `_start` `0x1419318` passes C `main` to `__libc_start_main`.

Inference: std's catch in `lang_start_internal` produces exit status 101 once unwinding out of
`main` completes. Not traced: drops during that unwinding, such as the runtime's, which could
delay the exit.

### 2. Rayon jobs (`0x565dd80`, `0x56696e0`) — new

Both `StackJob::execute` monomorphs call the same closure, `0x5443930`, inside catch-all rows:

| Monomorph | Landing pad | Built by | Into-result function |
| --- | --- | --- | --- |
| `0x565dd80` (cold) | `0x565dfba` | `0x4f0d6b0` | `0x5448770` |
| `0x56696e0` (cross) | `0x5669999` | `0x59eae00` | `0x5448ea0` |

- In `0x565dd80`, the landing pad takes the payload through `0x5bb19f0` and stores
  `JobResult::Panic`, then sets the latch (`0x565df27`). The tag is computed as
  `lea r13,[r12+3]` at `0x565e00b`. `r12` is set to `0x8000000000000000` at `0x565dd91`, and
  nothing writes it before the closure call or on the landing-pad path, so the tag is
  `0x8000000000000003`.
- `0x4f0d6b0` uses the thread-local `LockLatch`, injects the job through `0x5bbfe20` and waits
  at `0x4f0d7bd`.
- `0x59eae00` injects at `0x59eaea6` and reads its result through `0x5448ea0` at `0x59eaf43`.
- Both into-result functions test `cmp rdx,2` and then call `0x5bbebc0`. That function calls
  slot `0x64e00f0` → `0x5c9af20` (`resume_unwind`). The panic therefore resumes on the thread
  that injected the job.

No catch intervenes on the re-raise path:

- the into-result calls `0x4f0d7e6` and `0x59eaf43`;
- the `resume_unwind` calls `0x54487b6`, `0x5448ee6` and `0x5bbebc1`.

Both injectors are called only from `0x59ec200`. Its only caller chain has no catch:
`0x4fcac10` → `0x4f152a0` → `0x4e47900` → `0x5a34440`.

### 3. The two trait-object roots — new identification

- `0x64b8a18` is slot 3 (`call_once`) of vtable `0x64b8a00`, which holds [`0x5a579d0`, size
  `0xb8`, align 8, `0x5a34440`]. It is the body of thread `"node slow abci_state driver"`,
  spawned by `0x5a6cbc0` at `0x5a6ce67`. This is where the rayon re-raise of section 2 ends.
- `0x64471b8` is slot 3 of vtable `0x64471a0`, which holds [`0x2a93c50`, size `0x718`,
  align 8, `0x2a92960`]. It is the body of thread `"node handle client blocks"`, spawned at
  `0x2aee360` (in `0x2aeaef0`) and `0x2cb9890` (in `0x2cb6500`).

Both spawns go through slot `0x64e1750` to `thread_spawn_forever`, `0x15d63c0`.

### 4. After the thread body unwinds

**New: std thread main.** `0x15d63c0` spawns through `0x15b73c0`. The thread's main closure is
`0x15b8e40`, slot 3 of vtable `0x64004f0`, and it reaches the body through `0x155fa60`
(`call [rsi+0x18]`, a cleanup row). That call, at `0x15b8e7b`, sits under a catch-all row with
landing pad `0x15b8f6b`. A panic therefore ends only that thread.

**From `RE-012-worker-completion-115`, offsets re-checked here.** The monitor is spawned at
`lu.rs:162:5`, with its state byte at `+0xba` (`0x15d6573`/`0x15ec372`). It:

- sleeps 1.0 s (`0x15ec3c1`);
- tests whether the thread's Packet `Arc` strong count is 1 (`0x15ec43c`);
- joins the thread (`0x15b8810`);
- sends `"crashing because thread_spawn_forever ended…"` over a oneshot (`0x15fbe20`).

The receiver is spawned at `lu.rs:368:9`, named `"Crasher: {name}"`, with its state byte at
`+0x48` (`0x15d6177`/`0x15ebfb7`). After printing `"… crashing process name={}:\n{}"`, it:

1. stores binary64 20.0 at `+0x50` (`0x15ec1f9`/`0x15ec203`);
2. polls the delay `0x15ebbe0` (`0x15ec218`); while it is pending, it stores state 4 and
   returns;
3. only then calls `0x15d6070` (`0x15ec296`).

`0x15d6070` calls two helpers (slot `0x64e0b20` at `0x15d6074`, then `0x15dc530` at
`0x15d6097`), then `std::process::exit(1)` (`0x15d609c`/`0x15d60a1` →
`0x5c9b030` → `0x5c9d030` → `exit`). `process::exit` has exactly three callers: `0x15d60a1`,
`0x2ae61b3` and `0x2ce0234`.

That packet shows the exit is conditional: on scheduling, on successful helper returns and on
the delay becoming ready.

## Reproduce

From the repository root (Python 3.12.3, capstone 5.0.7, NumPy):

```sh
p=research/work-items/RE-008-node115-panic-exit-paths
python3 -B "$p/verify.py"            # re-derive every fact and compare with records.json (~40 s)
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`verify.py` imports the `Image`, reference census and LSDA classifier from the landed packet
`RE-008-node115-link-staking-second-write-exits/verify.py`. It checks:

- 29 complete reference sets;
- 32 call edges without a catch (one indirect);
- 4 catch-all rows;
- 92 instruction witnesses (mnemonic and target or operands);
- 2 `r12` no-write ranges;
- 11 relative slots and 4 vtables;
- the strings and 6 panic locations.

Negative controls patch a copy of the image in memory, bypass the digest check and re-run
every check. Each of the 7 controls must be rejected by the check it targets:

- `lang_start` 101 → 102;
- the `JobResult` niche base `0x80…` → `0x40…`;
- the crasher delay 20.0 → 21.0;
- C `main`'s reference to Rust `main` moved by one byte;
- each of the tokio, rayon-cold and thread-main catch rows rewritten as a cleanup row
  (action 0).

A flipped digest is rejected as well.

`offline.log` holds the output. The binary is never executed.

## Limitations and next step

- Not traced: the role of `mov ebx,0x65` through `lang_start_internal`'s LSDA.
- Not traced: the tokio task vtables that tie the monitor and crasher futures to their spawn
  sites. This packet relies on matching state offsets and on `RE-012-worker-completion-115`.
- Not established: during the window of at least 20 s before exit, other threads (info and
  RPC, gossip, snapshot writers) may read or persist the partially mutated exchange state.
  Ownership of that state (the driver thread's stack, which unwinding drops, or a shared
  `Arc`/`Mutex`) is also open. This is the next bounded step.
