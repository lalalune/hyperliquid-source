# RE-001: interpret the #115 thread_rng fork handler 0x5bb99b0, its registration 0x5bb9650/0x5bb96c0, the TLS destructor 0x5bb9630 and the getter 0x5bb9730

- Component ID: foundation (issue #3906, RNG begin/refill caller boundary)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `2de97809a8`
- Claim status: observation (interpreted target bytes with hooked imports).
  Source names (rand 0.8.5, std, glibc) are inferences from Location
  records, message bytes and dynamic symbols listed below.
- Scope included and excluded: the five complete FDEs `0x5bb99b0..0x5bb99b9`
  (fork handler), `0x5bb9650..0x5bb96be` and `0x5bb96c0..0x5bb972e` (the
  closure behind the vtable `0x64bd6a0` that
  [RE-001-node115-thread-rng-init-emulation](../RE-001-node115-thread-rng-init-emulation/README.md)
  passes to the call through `0x64df9f0`), `0x5bb9630..0x5bb964b` (the
  destructor `0x5bb9340` registers) and `0x5bb9730..0x5bb9781` (a standalone
  TLS getter). Excluded: `fork()`, glibc's `__register_atfork`, the panic
  bodies and the call through `0x64df9f0` itself.

## Reproduce

From the repository root, with the hydrated pinned artifact, Python 3.12.3
and Capstone 5.0.7:

```sh
python3 -B research/work-items/RE-001-node115-thread-rng-fork-handler-emulation/verify.py
```

`verify.py` imports the init packet's rig, so it runs the TLS rig too. It
maps the eight bytes of the `.bss` fork counter `0x64fff30` as writable
packet-local memory and re-derives every row and fact in about two
seconds. It fails on any difference from [rows.tsv](rows.tsv) or
[verification.json](verification.json). `--write` regenerates both after
review. The captured node is never executed.

## Evidence

Coordinates are ELF virtual addresses.

Static facts (`verification.json`):

- None of the five FDEs has an LSDA. They hold 2, 25, 25, 9 and 19
  instructions.
- `0x5bb99b0` is `lock inc qword ptr [rip + 0x946578]` on `0x64fff30`, then
  `ret`. `0x64fff30` lies in `.bss` and is the fork counter that the draw
  window `0x150139d` reads
  ([RE-001-node115-rng-reseed-emulation](../RE-001-node115-rng-reseed-emulation/README.md)).
- Slot `0x64ec1c0 -> 0x63f09f0`. That stub runs `endbr64`, then
  `mov rcx,[0x64efa20]`, then `jmp 0x63f1b90`. `0x63f1b90` jumps through GOT
  `0x64eea18`, which is `R_X86_64_JUMP_SLOT __register_atfork`. Inference:
  glibc's static `pthread_atfork` wrapper, which adds `__dso_handle`.
- On a nonzero result, the closure passes template `0x43b1e1` (byte `0x26`,
  the 38 bytes "libc::pthread_atfork failed with code ", then `c0 00`), the
  `i32` formatter slot `0x64e02e0 -> 0x1688c00` and Location `0x64bd740` =
  `rand-0.8.5/src/rngs/adapter/reseeding.rs:327:17` to slot
  `0x64df6b8 -> 0x1680e80`. A taken flag calls slot `0x64df830 -> 0x1680c10`
  with Location `0x64bd6c8` = `library/std/src/sync/once.rs:159:50`.

Observations from the interpreted rows ([rows.tsv](rows.tsv), 19 rows):

- **Fork handler.** It adds 1 to the 64-bit counter, wrapping
  `2^64-1 -> 0` (`2^63-1 -> 2^63` passes the sign boundary that the draw
  window tests).
- **Registration.** `0x5bb9650` and `0x5bb96c0` behave identically. Each
  reads the one-byte flag behind its captured pointer and clears it. For
  flag 1 it calls `0x63f09f0(0x5bb99b0, 0x5bb99b0, 0x5bb99b0)`: the same
  handler for prepare, parent and child. A zero result returns. A nonzero
  result (12) raises the formatted panic with that status. A flag of 0
  raises the unwrap panic. Neither panic has a landing pad.
- **TLS destructor `0x5bb9630`.** It always stores state 2 first. For an old
  state 1 it decrements the strong count. At zero it tail-jumps through slot
  `0x64e09a0` to the Rc drop `0x5bb99c0`, which frees the `0x170`-byte box
  once the weak count also reaches zero. Old states 0 and 2 only receive
  the 2.
- **Getter `0x5bb9730`.** The same TLS sequence as the prologue of
  `0x1501360`, as one function. It returns the Rc pointer in RAX with the
  strong count incremented. An alive slot gives strong 2. A new slot runs
  the init closure through `0x5bb9340` and gives strong 2. A destroyed slot
  raises the access panic with Location `0x64bd6e0`. Strong `2^64-1` stores
  0 and reaches `ud2` at `0x5bb977f`. Inference: `rand::thread_rng()`.

Inference (POSIX `pthread_atfork` semantics, not modelled): each `fork()`
runs prepare and then parent or child. Each process's counter then exceeds
a ThreadRng's stored epoch E by 2. The window computes `E - (E + 2)`, whose
sign bit is set, so the next block reseeds before it refills.

Executed instructions: `0x5bb99b0` 2/2, `0x5bb9650` 25/25, `0x5bb96c0`
25/25, `0x5bb9630` 9/9, `0x5bb9730` 19/19.

Byte controls (`verification.json`; every row re-derived on patched bytes):

| Patch | Bytes | Rows changed |
| --- | --- | ---: |
| handler `inc -> dec` at `0x5bb99b3` | `05->0d` | 4 |
| handler pointer +1 at `0x5bb9665` | `47->48` | 2 |
| `0x5bb9650` flag compare 1 -> 2 at `0x5bb965f` | `01->02` | 2 |
| `0x5bb96c0` status test `jne -> je` at `0x5bb96eb` | `75->74` | 2 |
| destructor state store 2 -> 3 at `0x5bb9637` | `02->03` | 5 |
| destructor `dec -> inc` at `0x5bb9641` | `08->00` | 3 |
| getter state compare 1 -> 2 at `0x5bb9739` | `01->02` | 1 |
| getter slot `-0x4a8 -> -0x4b0` at `0x5bb9748` | `58->50` | 2 |
| padding after `0x5bb9650` at `0x5bb96be` | `cc->90` | 0 (expected) |

## Implementation and comparison

No Rust code changes. `node115-rng-buffer-selection` takes the global
counter as the `epoch` argument of `begin`. This packet identifies the
counter's only interpreted writer, the handler `0x5bb99b0`. The counter
stays a caller-supplied input.

## Results and limitations

19/19 rows derive from the target bytes. All instructions of the five FDEs
ran, and 9/9 byte controls behave as declared. No byte window, gate or
generated file changes.

Limits: `fork()` and `__register_atfork` are not modelled, so the per-fork
increment of 2 is an inference. No other writer of `0x64fff30` was
searched. The call through `0x64df9f0` that runs the closure once is
hooked in the init packet.

Next question: which other #115 functions test `fs:[-0x4a0]` and call
`0x5bb9340`? A census of those inlined thread_rng sites would bound the
users of this ThreadRng box.
