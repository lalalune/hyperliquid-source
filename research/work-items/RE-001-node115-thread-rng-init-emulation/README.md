# RE-001: interpret the #115 thread_rng init closure 0x5bb9387..0x5bb954d and the first draw of a fresh ThreadRng

- Component ID: foundation (issue #3906, RNG begin/refill caller boundary)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `a5caa83111`
- Claim status: observation (interpreted target bytes with hooked imports).
  Source names (rand 0.8.5, std) are inferences from the Location records
  and message bytes listed below.
- Scope included and excluded: the init closure `0x5bb9387..0x5bb954d` of
  the lazy initializer `0x5bb9340`, its error arm `0x5bb95ef..0x5bb9622`, its
  allocation-failure arm `0x5bb95c6..0x5bb95d6` and the call it makes when
  the `.data` word `0x64fdfb8` is nonzero (`0x5bb9598..0x5bb95c6`). Also the
  first draw of the new box through `0x1501360`, using the rig of
  [RE-001-node115-thread-rng-tls-emulation](../RE-001-node115-thread-rng-tls-emulation/README.md),
  which this packet imports. Excluded: the bodies of the hooked imports
  (entropy provider, CPU detection, the call through `0x64df9f0`, allocator,
  allocation-failure handler, the error panic `0x5bb9790`, destructor
  registration, block refill), and the unreachable arm
  `0x5bb95d6..0x5bb95ef`, which a byte control shows is not executed.

## Reproduce

From the repository root, with the hydrated pinned artifact, Python 3.12.3
and Capstone 5.0.7:

```sh
python3 -B research/work-items/RE-001-node115-thread-rng-init-emulation/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-rng-buffer-selection/Cargo.toml
```

`verify.py` re-derives every row and fact from the ELF bytes in about two
seconds. It fails on any difference from [rows.tsv](rows.tsv),
[verification.json](verification.json) or the byte copy
`src/node115-rng-buffer-selection/tests/target_init.tsv`. `--write`
regenerates all three after review. The captured node is never executed:
`tools/x86_115.py` interprets the bytes.

## Evidence

Coordinates are ELF virtual addresses.

Static facts (`verification.json`):

- `0x5bb9340..0x5bb9622` is one FDE (738 bytes, 157 instructions) without an
  LSDA.
- The error panic `0x5bb9790` passes the format template at `0x436dc3`
  (byte `0x21`, the 33 bytes "could not initialize thread_rng: ", then
  `c0 00`) and the Location `0x64bd6f8` = `rand-0.8.5/src/rngs/thread.rs:72:17`.
  It calls through slot `0x64df6b8 -> 0x1680e80`. Its error vtable `0x64bd7c0`
  holds drop 0, size 4, align 4.
- The call at `0x5bb95bb` goes through slot `0x64df9f0 -> 0x5c87d50` with
  RDI = `0x64fdfb8`, ESI = 0, RDX = a pointer to a pointer to a one-byte flag
  set to 1, RCX = vtable `0x64bd6a0` (drop 0, size 8, align 8, then
  `0x5bb96c0` and `0x5bb9650`), and R8 = Location `0x64bd728` =
  `rand-0.8.5/src/rngs/adapter/reseeding.rs:319:18`. The word `0x64fdfb8`
  lies in `.data` and holds 3 in the file. `0x5bb9445..0x5bb944d` skips the
  call only when the word is 0. Inference: this is rand's
  `register_fork_handler` `Once::call_once`, with std's futex `Once`
  encoding 0 as complete.
- The unreachable arm `0x5bb95d6` passes the 40-byte message "internal
  error: entered unreachable code" (`0x9400de`) and Location `0x64bd688` =
  `library/std/src/sys/thread_local/native/lazy.rs:98:36` to slot
  `0x64df730 -> 0x1680e60`.

Observations from the interpreted rows ([rows.tsv](rows.tsv), 17 rows):

- **Fresh box.** On success, `0x5bb9485..0x5bb954d` stores every byte of
  the `0x170`-byte box except the last 8:

  | Bytes | Value |
  | --- | --- |
  | `+0x00` strong, `+0x08` weak | 1, 1 |
  | `+0x10..+0x110` buffer | 64 zero words |
  | `+0x110` cursor | 64 (exhausted) |
  | `+0x118..+0x120` | 8 bytes copied from the uninitialized stack word `[rsp]` (the closure pointer when the call through `0x64df9f0` ran) |
  | `+0x120..+0x150` key state | the 32 provider bytes, then 16 zero bytes |
  | `+0x150` base budget, `+0x158` remaining | `0x10000`, `0x10000` (immediates at `0x5bb952c`, `0x5bb9537`) |
  | `+0x160` observed epoch | 0 |
  | `+0x168..+0x170` | never written |

  The key state is the same on the SSE arm (copy and zero, `0x5bb93e4`) and
  on the AVX arm (`0x5bb99e0` with the zero nonce `0x459348`), whether the
  CPU cache at `0x6500098` is set or detection runs. Then the box is stored
  at `fs:0-0x4a8`, the state becomes 1, and the destructor `0x5bb9630` is
  registered.
- **Failures.** The provider is asked for 32 bytes into a zeroed buffer. A
  nonzero EAX status is boxed in 4 bytes (`A4`) and passed with vtable
  `0x64bd7c0` to `0x5bb9790`. Nothing has been stored by then, so the TLS
  slot stays at state 0. From `0x1501360` the panic leaves through call
  site `0x1501690`, which has no landing pad. A failed 4-byte allocation
  calls the handler with `(4, 4)`. A failed box allocation calls it with
  `(0x10, 0x170)`.
- **First draw** (entry `0x1501360`, state 0). With global fork counter G,
  the first draw refills when `0 - G` has a clear sign bit (G = 0, `2^63+1`,
  `2^64-1`), keeping epoch 0. It reseeds first when the sign bit is set
  (G = 1, `2^63`; also on the AVX arm), storing epoch G. Both leave remaining
  `0xff00`, cursor 1 and the first refilled word.

**Resolved inference.** The reseed packet says `ReseedingRng::new` maps the
threshold into `1..=i64::MAX` (an inference not checked against the target).
In #115 the thread_rng constructor contains no mapping code: it stores the
constant `0x10000` for both the base and the remaining budget. In
[RE-001-node115-rng-reseed-emulation](../RE-001-node115-rng-reseed-emulation/README.md)
neither the window nor the reseed helper writes the base in any of the 127
rows, and the first draws here keep `0x10000`. So a box built by `0x5bb9340`
reaches the draw window with base `0x10000`. The reseed packet's 13
`base - 256` overflow rows need a base below `i64::MIN + 256`. They are
reachable only from the policy model's wider `State` domain, unless other
code writes the base. Other writers of the box were not searched.

Coverage of the 157 instructions of `0x5bb9340`: 137 executed. The closure
ran 85/85, the error arm 12/12, the `0x64fdfb8` arm 9/9 and the
allocation-failure arm 3/3. The 20 unexecuted instructions are the
unreachable arm (4), the state-1 and state-2+ dispatch (4), the
`init`-argument path (7) and the drop of an old value (5). The TLS
packet's lazy and `initial-reentrant` rows run all but the unreachable
arm. `0x5bb99e0`: 21/32.

Byte controls (`verification.json`; every row re-derived on patched bytes):

| Patch | Bytes | Rows changed |
| --- | --- | ---: |
| strong 1 -> 2 at `0x5bb9488` | `01->02` | 12 |
| weak 1 -> 0 at `0x5bb9490` | `01->00` | 12 |
| cursor 64 -> 63 at `0x5bb94f9` | `40->3f` | 12 |
| base `0x10000 -> 0x10001` at `0x5bb9533` | `00->01` | 12 |
| remaining `0x10000 -> 0x20000` at `0x5bb9540` | `01->02` | 9 (reseeds restore the base) |
| epoch 0 -> 1 at `0x5bb9549` | `00->01` | 11 |
| box size `0x170 -> 0x160` at `0x5bb9472` | `70->60` | 13 |
| seed length 32 -> 31 at `0x5bb939d` | `20->1f` | 17 |
| provider status test `jne -> je` at `0x5bb93ad` | `85->84` | 17 |
| cached AVX bit `0x4000 -> 0x2000` at `0x5bb93df` | `40->20` | 2 |
| detected AVX bit `0x4000 -> 0x2000` at `0x5bb940a` | `40->20` | 1 |
| `0x64fdfb8` test `jne -> je` at `0x5bb944e` | `85->84` | 13 |
| error box size 4 -> 8 at `0x5bb95f2` | `04->08` | 4 |
| error vtable +8 at `0x5bb9606` | `b6->be` | 3 |
| `int3` at the unreachable arm `0x5bb95d6` | `48->cc` | 0 (expected) |

## Implementation and comparison

`State::thread_rng(seed)` in `src/node115-rng-buffer-selection/src/lib.rs`
builds the logical fields of the fresh box: cursor 64, zero buffer, seed
plus 16 zero bytes, base and remaining `State::THREAD_RNG_BUDGET` =
`0x10000`, epoch 0. The provider stays caller-owned, and so does the
native panic when it fails. `tests/target_init.rs` replays the 12
successful rows: six fresh states, and six first draws through `begin`,
`EntropyRequest::resume` and `RefillRequest::complete` with the packet's
hook fixtures. It compares end/word, buffer, cursor, key, base, remaining,
epoch and the provider sequence (CPU detection `D` is not modeled). It
asserts that the 5 failing rows stored nothing. Ten one-column corruptions
are rejected. Six constructor mutants were each rejected by the replay:
cursor 63, budget `0x10001`, remaining `0x10000 - 1`, epoch 1, a nonzero
key tail, and a nonzero buffer. Rc counts, padding, tail and TLS columns
describe the native box and are not part of the logical `State`.

## Results and limitations

17/17 rows derive from the target bytes. 12/12 successful rows replay
through the Rust policy crate, and 15/15 byte controls behave as declared.
No byte window, progress gate or generated file changes.

Limits: the hooked bodies listed in the scope are not interpreted. The
`0x64fdfb8` hook records its arguments but does not run the closure or
update the word. Unwinding uses only the LSDA of `0x1501360`. The
padding value depends on stack contents and is not reproducible by the
logical model.

Next question: does the closure reached through vtable `0x64bd6a0`
(`0x5bb9650`/`0x5bb96c0`) call `pthread_atfork` with handlers that
increment the `.bss` fork counter `0x64fff30` read by the draw window? If
so, the global G in these rows and in the reseed packet would be bound to
the target's fork handler rather than supplied.
