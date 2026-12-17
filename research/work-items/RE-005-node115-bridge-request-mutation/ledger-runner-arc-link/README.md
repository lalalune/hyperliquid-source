# RE-005: the drain state S sits behind the write lock of the fast_abci_engine Arc that "node handle client blocks" applies blocks through

- Component ID: bridge, withdrawals (#3917). `../ledger-drain-freeze-flag/`
  showed that the end-of-block drain `0x51fd0d0` gets `self = [S+0x450]+0x7c0`,
  where S is what `0x4fcb590` passes on as `[rsi+0x20]+0x6b0`. It also showed
  that `0x5a6bfb0` puts the 0x4e38-byte box at `+0x450` of a 0x470-byte S. It
  left one link open: is the object `0x4fcb590` locks the Arc `0x5a6bfb0`
  returns? This packet closes that link.
- Target release and full SHA-256: Linux x86-64 node #115, 105896032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: written on origin/main `4cbc853f63`. There
  is no upstream source.
- Claim status: the rows and links are observations of target instructions
  interpreted by `tools/x86_115.py` under the stubs and start states below.
  Pinned bytes, FDE extents, slots, the vtable, string bytes and the
  direct-call census are observations checked by `verify.py`. The reaching
  definitions come from `census.py` (capstone); `verify.py` does not re-run
  them and their output is in `offline.log`. "Runner", "lock", "Arc", "thread",
  "closure", "tracking" and "untracked" are inferred labels. The names
  `fast_abci_engine`, `fast_height`, `node_slow_abci_engine`,
  `node handle client blocks` and `run_node_apply_abci_block` are the string
  bytes the code passes.
- Scope included: `0x5a6bfb0` from `0x5a6c0af` (the box in RAX) to `0x5a6c684`
  (both runners returned), with the runner builder `0x567bd50` and the
  transforms `0x567bc40` and `0x567bb70` interpreted as target code. Then the
  chain from the returned Arc to `0x56186c0`: the poller `0x2aeaef0` at
  `0x2aec3f5..0x2aeca8a` and `0x2aee269..0x2aee366`, the closure call
  `0x2a92960` (whole), `0x5a6e1e0` at `0x5a6e9ad..0x5a6ea15`, `0x4f122c0`
  (untracked path, whole) and `0x4fcb590` from entry to `0x4fcb79a`. Scope
  excluded: the leaf callees (stubbed, listed below), the tracked path of
  `0x4f122c0` beyond its census, the twin poller `0x2cb6500` (it has the same
  slot calls and vtable reference but was not interpreted), the spawn helper
  `0x15d63c0`, and the sync helpers `0x14c3950`, `0x1533e80` and `0x14c4d00`.

## Harness (assumptions, stated once)

- Run A starts at `0x5a6c0af` with RAX = the box (0x4e38 bytes, height word
  `0x123400005678` at `+0x28`), R13 = the memcpy slot value it loaded at
  `0x5a6c07c`, RBX = a context whose `+0x28` is readable, EBP = the EDX flag,
  and a 0x6470-byte frame of marker words. Rows: the byte behind GOT slot
  `0x64e5bf8` (`0x64fdc1c`) is 0 or 1, and EDX is 0 or 1 (4 rows).
- Stubs write recognisable 8-byte-indexed patterns and record their
  arguments: `0x38c6590` (0x450 bytes), `0x154c700` (0x28), `0x47721f0` (0x2a8,
  tag by ECX), `0x4771dc0` (0x108), `0x4784750` (0x2a8), `0x5649680` (0xb70).
  The layout step `0x5a08720` writes `i64::MIN` at `[rdi]` (the branch at
  `0x5a6c188` then frees nothing) and does not write S. malloc is a bump
  allocator; memcpy copies; `0x4f1b280` returns a handle marker; the others
  record only.
- Run B places the 0xb38 bytes Run A returned (row flag 1, EDX 0) at a fixed
  address A and runs six windows on them in order, each starting from the
  previous window's output: B0 the poller's state store (RAX = A, RDX = a slow
  stand-in, R12 = `[rsp+0x10]` = the state, state byte `+0x2a1a` = 1, the
  qword at `[rsp+0x140]` = 0 as stored at `0x2aec38f` before the window, and
  `[0x64f01d8]` = `[[0x64e0918]+0x50]` = 0 so neither log branch is taken);
  B1 the closure build and spawn; B2 the closure call; B3 the client loop
  window with r15 = the closure (justified by the census); B4 `0x4f122c0`
  with the byte at `[rsi+0x20]` forced to 0; B5 `0x4fcb590` with clock stubs
  (`0x5c842e0` returns (1000, 5), `0x5c84210` writes tag 1).

## Evidence (observations)

Run A, 4/4 rows (`records.json` `rows`):
- `0x567bd50` receives S at `rsp+0x2b0` (copied from `rsp+0x1240` at
  `0x5a6c1cc`), the name `fast_abci_engine` (`0x4519a0`, 16 bytes) and the
  Location `0x64b89d0`. The S tail is: box at `+0x450`, at `+0x458` a fresh
  0x18-byte Arc (strong 1, weak 1, value = box `+0x28`), `0xf6401a` at `+0x460`,
  dword 0 at `+0x468`, bytes 0 at `+0x46c` and `+0x46d`. `0x5a08720` gets
  RSI = `rsp+0x1240` with the box at `+0x450`.
- The 0xb28-byte runner `0x567bd50` returns has qword 0 at `+0x6a8` and the
  0x470 bytes of S at `+0x6b0` (the only 8-aligned offset where S occurs), so
  S ends at `+0xb20`. The byte at `+0xb20` is `[0x64fdc1c] != 0` (`setne`,
  0 and 1 in the rows). Also `+0` = 0, `+0x10/+0x18/+0x20` = a String
  (16, heap copy of `fast_abci_engine`, 16), dword `+0x128` = 1000000000,
  `+0x130` = the `0x154c700` output, `+0x158` = the `0x47721f0` output with
  ECX 1 and `+0x400` the one with ECX 0.
- `0x567bc40` changes only `+0x28..+0x130` (the `0x4771dc0` output, called
  with the name). `0x567bb70` changes only `+0x158..+0x400` (the `0x4784750`
  output of the old `+0x158` value). Both move all 0xb28 bytes.
- `0x5a6bfb0` writes 1 and 1 before the runner, allocates 0xb38 bytes and
  copies them in. In the allocation A: the lock word is `A+0x6b8` (0), S is at
  `A+0x6c0` and the box at `A+0xb10`. `0x4f1b280` gets RDI = `A+0x140`,
  RSI = `A+0x10`, `fast_height` and Location `0x64b89e8`. The function returns
  RAX = A and RDX = the 0xb80-byte slow allocation.

Run B, 7/7 links (`records.json` `chain`):
- B0: after `call [0x64e7440]` (`0x2aec3ef`), RAX goes to r14, r12
  (`0x2aec564`) and `[rsp+0xa80]`, RDX to `[rsp+0x28]` and `[rsp+0xa88]`.
  Through copies of 0x6b8 and 0x7f0 bytes they reach state `+0x838` (A) and
  `+0x840` (slow), with tag 0 at state `+0x198` (`0x2aeca48`, `0x2aeca63`).
- B1: the poller clones A (strong 2 at `0x2aee270`), copies state
  `+0x198..+0x858` to closure `+0..+0x6c0` (so closure `+0x6a0` = A), puts
  state `+0x9a8` at closure `+0x708`, allocates 0x718 bytes and calls the
  spawn helper `0x15d63c0` (slot `0x64e1750`) with `node handle client blocks`
  (`0x605bc9`, 25 bytes), the closure and vtable `0x64471a0`. That vtable is
  drop `0x2a93c50`, size 0x718, align 8, call `0x2a92960`; `0x64471b8` is the
  only RELATIVE slot to `0x2a92960`.
- B2: `0x2a92960` calls slot `0x64e71d0` (`0x5a6e1e0`, its only RELATIVE slot,
  no e8 caller) with RDI = the closure and R8 = closure `+0x708`.
- B3: with r15 = the closure, `0x5a6e1e0` loads A from `+0x6a0`
  (`0x5a6e9ad`) and calls `0x4f122c0` (`0x5a6ea10`, its only caller) with
  RSI = `A+0x140`, RDX = `rsp+0x290` whose `+0x20` is `A+0x10`, the name
  `run_node_apply_abci_block` (`0x93b117`, 25 bytes) and Location `0x64b8be0`.
- B4: with the byte at `[rsi+0x20]` = 0, `0x4f122c0` calls `0x4fcb590` with
  RSI = its RDX (`0x4f1234c`).
- B5: `0x4fcb590` sets the word at `A+0x6b8` from 0 to 8 (`lock cmpxchg` at
  `0x4fcb6ab`) and calls `0x56186c0` with closure `+0x20` = `A+0x6c0`. The
  qword at `+0x450` of that pointer is the box from Run A.

Census (`census.py`, output in `offline.log`): in `0x5a6e1e0` the only
definition of r15 reaching `0x5a6e9ad` is `0x5a6e865` (`mov r15, r14`); r14
there comes only from `0x5a6e72a`/`0x5a6e7a3` (`mov r14, [rsp+0x28]`); the
only write to `[rsp+0x28]` is `0x5a6e27f` (`mov [rsp+0x28], rbx`) with rbx only
from `0x5a6e203` (`mov rbx, rdi`); RSP changes only in the prologue and
epilogue. One `lea rax, [rsp+0xf]` (`0x5a6f086`) is stored as a field of an
argument block, read here as a byte out-pointer (not traced). In `0x4f122c0`
the only write to `[rsp]` is `0x4f123b2` (`mov [rsp], rbp`), rbp there comes
only from `0x4f122d1` (`mov rbp, rdx`), and RSI at the tracked call
`0x4f12b02` comes only from `0x4f12afe` (`mov rsi, [rsp]`). No instruction
copies RSP into another register.

So the drain's `self` is `[A+0x6c0+0x450]+0x7c0`, where A is the fast_abci_engine
Arc that `0x5a6bfb0` returns: the poller keeps it at state `+0x838`, the
`node handle client blocks` closure carries it at `+0x6a0`, and each
`run_node_apply_abci_block` call write-locks `A+0x6b8` before handing S on.

Byte controls (each must change the result; `records.json` has the counts):

| Control | Patch | Changed |
|---|---|---|
| lock word 1 | `0x567bd78` 0x00 to 0x01 | 4/4 rows |
| S copy 0x468 | `0x567bd85` 0x70 to 0x68 | 4/4 rows |
| S destination `+0x6b0` | `0x567c0ca` 0xa8 to 0xb0 | 4/4 rows |
| S move 0x470 | `0x567c0de` 0x78 to 0x70 | 4/4 rows |
| `setne` to `sete` | `0x567c0fc` 0x95 to 0x94 | 4/4 rows |
| box at S `+0x448` | `0x5a6c10e` 0x90 to 0x88 | 4/4 rows |
| tracking move 0xb20 | `0x567bcf3` 0x28 to 0x20 | 4/4 rows |
| observed field `+0x150` | `0x567bb87` 0x58 to 0x50 | 4/4 rows |
| Arc strong 2 | `0x5a6c2c6` 0x01 to 0x02 | 4/4 rows |
| body pointer `+0x18` | `0x5a6c321` 0x10 to 0x18 | 4/4 rows |
| return the slow runner | `0x5a6c680` 0xf0 to 0xf8 | 4/4 rows |
| poller r12 from r15 | `0x2aec566` 0xf4 to 0xfc | B0..B5 |
| state copy 0x690 | `0x2aeca5f` 0xb8 to 0x90 | B0..B5 |
| closure copy 0x6a0 | `0x2aee2a7` 0xc0 to 0xa0 | B1, B3, B5 |
| shim r8 from `+0x700` | `0x2a929ae` 0x08 to 0x00 | B2 |
| client Arc from `+0x6a8` | `0x5a6e9b0` 0xa0 to 0xa8 | B3, B5 |
| client body `+0x18` | `0x5a6e9b7` 0x10 to 0x18 | B3, B5 |
| apply runner from `+0x18` | `0x4fcb5af` 0x20 to 0x18 | B5 |
| apply lock `+0x6b0` | `0x4fcb6b0` 0xa8 to 0xb0 | B5 |
| apply S `+0x6b8` | `0x4fcb77f` 0xb0 to 0xb8 | B5 |

## Reproduce

From the repository root. `verify.py` needs Python 3 with numpy (the direct-call
census) and `tools/x86_115.py`; `census.py` also needs capstone. The node binary
is read as bytes and never executed.

~~~sh
python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-runner-arc-link/verify.py
python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-runner-arc-link/census.py
(cd research/work-items/RE-005-node115-bridge-request-mutation/ledger-runner-arc-link && sha256sum -c MANIFEST.sha256)
~~~

Pass `--write` to `verify.py` to regenerate `records.json`.

## Evidence

- Change types: non-ui
- Test results: `verify.py` PASS: 4/4 rows, 11/11 runner controls, 7/7 links,
  9/9 chain controls. `census.py` output as above. See `offline.log`.
- Proof of change: this packet.
- Runtime logs: static interpretation only. There was no captured execution,
  networking, keys or datasets.

## Implementation and comparison

Not yet implemented in Rust: the packet establishes where the drain state
lives and how it is reached; `RecordingLedger::drain_block` in
`src/bridge/src/finalized_withdrawal.rs` is unchanged.

## Results and limitations

- 4/4 runner rows and 7/7 chain links interpreted with 0 halts; 20/20 byte
  controls detected
- 79 pinned instruction runs, 8 FDE extents, 19 relocated slots plus the memcpy GLOB_DAT, the 4 vtable words,
  5 strings, and 9 direct-call census entries

This is interpretation of target bytes under stubbed callees and chosen start
states, not native execution and not binary equivalence. Open:
- the stubbed callees: what `0x154c700` registers at runner `+0x130` (its byte
  `+0x20`, runner `+0x150`, selects the tracked path of `0x4f122c0`), what
  `0x4771dc0`, `0x4784750` and `0x47721f0` build, and whether `0x5a08720`
  writes S
- the tracked path of `0x4f122c0` is covered by the census only
- the twin poller `0x2cb6500` (same slot calls, the vtable's second reference
  at `0x2cb9884`) was not interpreted
- the drain's sync helpers `0x14c3950`, `0x1533e80`, `0x14c4d00` and the file
  handling of writer `0x4e3d4a0`

No progress gate is requested.
