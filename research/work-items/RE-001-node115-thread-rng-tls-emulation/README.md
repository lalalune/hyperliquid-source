# RE-001: interpret the #115 thread_rng TLS prologue 0x1501360..0x150139d, its slow path and its Rc cleanup

- Component ID: foundation (issue #3906, RNG begin/refill caller boundary)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `98f4e202f`
- Claim status: observation (interpreted target bytes with hooked imports).
  One premise is supplied: the init closure `0x5bb9387..0x5bb954d` of the
  lazy initializer returns the Rc box. No Rust code changes.
- Scope included and excluded: the TLS fast path `0x1501360..0x150139d`, the
  slow path `0x150167e..0x15016ab`, the overflow trap `0x1501478`, the normal
  release `0x150165d..0x150167e` and both landing pads `0x15016b5..0x15016f0`
  of the `0x1501360..0x15016f0` FDE. Also the lazy initializer `0x5bb9340`
  except its init closure, and the Rc drop `0x5bb99c0`. The 127 reseed
  rows of
  [RE-001-node115-rng-reseed-emulation](../RE-001-node115-rng-reseed-emulation/README.md)
  now run from the function entry. Excluded: the init closure (seed,
  ChaCha setup, the `0x64fdfb8` check, the 0x170-byte allocation), the
  formatting tail after `0x1501409`, the bodies of the hooked imports, and
  the unwinder's phase 1.

## Reproduce

From the repository root, with the hydrated pinned artifact, Python 3.12.3
and Capstone 5.0.7:

```sh
python3 -B research/work-items/RE-001-node115-thread-rng-tls-emulation/verify.py
```

`verify.py` re-derives every row and fact from the ELF bytes and fails on any
difference from [rows.tsv](rows.tsv) or
[verification.json](verification.json); `--write` regenerates both after
review. It also fails unless the 127 policy rows equal
`src/node115-rng-buffer-selection/tests/target_emulation.tsv` byte for byte.
It imports the reseed packet's rig, cases and hooks, and runs in about three
seconds. The captured node is never executed: `tools/x86_115.py` interprets
the bytes.

The three `fs`-prefixed instructions are outside the shared decoder. Their
nine bytes each and Capstone text are checked. `verify.py` decodes them
locally from the code bytes (so byte controls apply) into absolute operands
over a fixed fs base, whose word 0 holds the thread pointer itself (x86-64
TLS ABI).

## Evidence

Coordinates are ELF virtual addresses.

Static facts (`verification.json`):

- FDEs `0x1501360..0x15016f0` (912 bytes, 218 instructions; same SHA-256 as
  the reseed packet), `0x5bb9340..0x5bb9622` (738 bytes) and
  `0x5bb99c0..0x5bb99dd` (29 bytes). Of these and the reseed helper, only
  `0x1501360` has an LSDA:
  `0x175b88`. Its call-site table (uleb128) has five entries:

  | Call sites | Landing pad | Action |
  | --- | --- | --- |
  | `0x15013df..0x1501459` (refill, reseed, calls through `0x64e0990` and `0x64df6e8`) | `0x15016b5` | 0 |
  | `0x150146f..0x1501478` (call through `0x64df498`) | `0x15016ba` | 0 |
  | `0x1501478..0x15016d9` (lazy init, access panic, allocation, frees, normal release) | none | 0 |
  | `0x15016d9..0x15016e2` (Rc drop inside a cleanup) | `0x15016ea` | 1 |
  | `0x15016e2..0x15016f0` (`_Unwind_Resume`) | none | 0 |

- Slots (`R_X86_64_RELATIVE`): `0x64e09a0 -> 0x5bb99c0` (Rc drop),
  `0x64e09a8 -> 0x5c9d1c0` (access panic), `0x64e0510 -> 0x5ca0d20`
  (destructor registration), `0x64df4c0 -> 0x1680cab`, which passes the
  36-byte message at `0x46e9bd`, "panic in a destructor during cleanup". The
  PLT stub `0x63f0a50` jumps through GOT `0x64ee178`, which is
  `R_X86_64_JUMP_SLOT _Unwind_Resume`. The access Location `0x64bd6e0` is
  `library/std/src/thread/local.rs:479:25`.

Observations from the interpreted rows ([rows.tsv](rows.tsv), 148 rows):

- **Fast path.** `0x150136e cmp byte fs:[-0x4a0],1` tests the state byte.
  Only 1 continues. `0x150137d`/`0x1501386` form `fs:0 - 0x4a8`, and
  `0x150138d` loads the Rc pointer from it. `0x1501390 inc qword [r14]` adds
  one strong reference (1 -> 2, 7 -> 8, `2^64-2 -> 2^64-1`). `0x1501399`
  keeps the handle at `[rsp]`, and the draw window receives it in R14.
  A strong count of `2^64-1` wraps to 0, which is stored, and `je` reaches
  `ud2` at `0x1501478` before the window.
- **Slow path.** Any other state byte (0, 2, 3, 255) goes to `0x150167e`,
  which calls `0x5bb9340(fs:0 - 0x4a8, 0)`. The second argument is `None`.
  `0x5bb9340` reads the state at `+8` (`0x5bb934f`). State 1 returns the
  storage pointer unchanged. State 0 takes the `init` value if one is passed
  and non-null; otherwise it runs the init closure. It then stores the new
  Rc at `+0`, sets state 1 and registers the destructor `0x5bb9630` for the
  storage through `0x64e0510`. A slot found Alive after the closure has its
  old Rc released instead (`0x5bb955f..0x5bb9572`; row
  `initial-reentrant`). Any state from 2 up returns null. A non-null result
  rejoins `0x150138d`. Null calls the access panic with Location
  `0x64bd6e0`. That call has no landing pad, so the panic leaves the frame
  with no cleanup and the strong count unchanged.
- **Reseed rows from the entry.** All 127 cases run from `0x1501360` with
  state 1 and strong count 1. Their 22 policy columns equal
  `target_emulation.tsv`. The 112 rows that reach `0x1501409` hold strong
  count 2, with the handle at `[rsp]`. The 13 overflow panics are raised in
  the helper, which has no LSDA. They unwind to call site `0x15013f2`,
  whose pad `0x15016b5` drops the handle (2 -> 1), and then call
  `_Unwind_Resume` with the exception object. The 2 allocation-failure rows
  end in the allocation-failure handler with strong count 2, because it is
  treated as aborting.
- **Release.** The normal release `0x150165d` and the pad path `0x15016d0`
  both decrement the strong count. At zero they call the Rc drop with RDI
  pointing at the handle slot. `0x5bb99c0` skips a dangling (`-1`) pointer
  and decrements the weak count. At zero it frees the box with size `0x170`
  and flags 0 through `0x64df4a0` (rows `release-strong1`,
  `overflow-strong0`; weak 2 only decrements). The release returns the
  caller's String slot in RAX. The pad `0x15016ba` first frees the formatted
  String when its capacity is nonzero (`free(STR,24,0)`). A panic from the
  Rc drop inside a cleanup reaches pad `0x15016ea`, which calls
  `0x1680cab` (`pad-drop-panics`).

Coverage: prologue 14/14, draw window 23/23, slow path 8/8, `ud2` 1/1,
release 12/12, pads 17/17, Rc drop 9/9, `0x5bb9340` 45/157 (the init
closure and its error and panic arms are not run).

## Implementation and comparison

No Rust code changes. The policy crate `src/node115-rng-buffer-selection` and
its replay are unchanged. Its 127 rows now hold from the function entry
`0x1501360` through the TLS fast path, rather than from a supplied R14.
`verify.py` asserts that equality, so `cargo test` in that crate and
`src/node115-entropy-provider/tests/reseed_composition.rs` keep consuming
the same vectors.

Unwinding is modelled from the LSDA. A panic raised in a hook (or in the
interpreted helper below the frame) looks up the innermost active call
site of `0x1501360`. RSP and the callee-saved registers are restored to
their values at that call. RAX is set to the exception object and RDX to
selector 0, and execution continues at the landing pad. A call site
without a pad ends the row as `unwound`.

Byte controls (`verification.json`; every row re-derived on patched bytes):

| Patch | Bytes | TLS rows changed | Policy rows changed |
| --- | --- | ---: | ---: |
| state compare 1 -> 2 at `0x1501376` | `01->02` | 133 | 0 |
| TLS slot `-0x4a8 -> -0x4b0` at `0x1501389` | `58->50` | 132 | 127 |
| strong `inc -> dec` at `0x1501392` | `06->0e` | 134 | 127 |
| overflow `je -> jne` at `0x1501394` | `84->85` | 134 | 127 |
| slow path `xor esi -> xor edi` at `0x150168f` | `f6->ff` | 5 | 0 |
| access Location +1 at `0x15016a1` | `3b->3c` | 3 | 0 |
| release `dec -> inc` at `0x1501663` | `08->00` | 2 | 0 |
| cleanup `dec -> inc` at `0x15016d6` | `08->00` | 18 | 0 |
| `0x5bb9340` Alive compare 1 -> 2 at `0x5bb9359` | `01->02` | 3 | 0 |
| `int3` in the unexecuted format loop at `0x15014e6` | `66->cc` | 0 (expected) | 0 |

## Results and limitations

148/148 TLS rows and 127/127 policy rows derive from the target bytes. The
reseed replay now starts at `0x1501360`. The caller's handle contract is
established: one strong reference is taken before the draw and released on
the normal path and on every unwinding path through the window's calls.
No byte window, gate or Rust code changes.

Hooks stand in for the access panic `0x5c9d1c0`, the destructor registration
`0x5ca0d20`, the cleanup abort `0x1680cab`, the free `0x635de30`,
`_Unwind_Resume`, and the allocation-failure handler. That handler is treated
as aborting; its body is not interpreted. Unwinding assumes that a catching
frame exists above `0x1501360`, as std's thread entry provides; phase 1 is not
modelled. The init closure is a premise, so the initial contents of a
freshly created ThreadRng are not established here.

Next question: interpret the init closure `0x5bb9387..0x5bb954d` with the
provider, CPU-detection, allocator and slot `0x64df9f0` hooks (the call
taken when the `.data` word `0x64fdfb8` is nonzero; inferred to be rand's
fork-handler `Once`). Does it store index 64, threshold and remaining `0x10000`,
fork counter 0 and key seed32 plus zero16 in a `0x170`-byte box? If so,
the policy crate can take its initial `State` from target evidence, and the
reseed packet's open inference (that the constructor maps the threshold
into `1..=i64::MAX`) can be tested against the constructor.
