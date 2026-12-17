# RE-012: what node #115's startup join helper checks before it returns joined state

- Component ID: `node-runtime` (issue #3927, task RE-012). This continues the next question of [the mode-2 startup route](../RE-012-node115-nonvalidator-mode2-startup-route/README.md): how the join helper `0x56467d0` accepts the state that `run-non-validator` starts from.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: repository `7453b0b39b790a052f7769609325b919c98ba6fa`. No external or unlicensed source was used.
- Claim status: `verify.py` re-derives every observation from the pinned ELF. These include instruction bytes, FDE extents, relocations including `.rela.plt`, Location records, the control-flow graph, edge cuts, dominators, reaching definitions and the argument bindings at the call site. Names such as "join handle", "result packet", "panicked thread", "digest" and "Arc header" are inferences from code shape and std Locations. They are marked as inferences where used.
- Scope included: the whole join helper FDE `0x56467d0..0x56471a8` on normal flow, and the call `0x2ad9fcc` in the gossip startup future poll (FDE `0x2ad7140..0x2adce3a`) with its argument window `0x2ad9e7a..0x2ad9fcc`. Scope excluded: the bodies of the loader `0x59ffa30`, the builder `0x3c13610`, the helpers `0x4e46090`/`0x41c5140` and the thread that produced the joined result; the poll's handling of a non-`0x44` result after `0x2ad9fe3`; runtime behaviour. No gate change.

## Result

The helper returns a `0x44` result only after every check below succeeds. Each check leads to its own exit. Its arguments are `rdi` = output, `rsi` = join handle, `rdx` = expected height, `ecx` = expected byte, `r8` = expected 32 bytes, `r9` = a `0x80`-byte value and stack argument 1 = a `0x30`-byte value.

| Exit | Reached only through | Result |
| --- | --- | --- |
| join error | `0x5646815` taken (`pthread_join` import status nonzero) | `panic_fmt` (`0x1680e80`) with `failed to join thread: {}`, std `sys/thread/unix.rs:127:9` |
| result packet shared | `0x5646832` or `0x5646847` taken (weak-lock `cmpxchg` 1 → -1 fails or strong count != 1) | `0x1680bd0` (inferred `Option::expect` failure) with `threads should not terminate unexpectedly` (41 bytes), std `thread/lifecycle.rs:247:14` |
| result absent | `0x564686a` taken (taken word equals `i64::MIN+1`, which is also what it leaves behind) | `0x1680c10` (inferred `Option::unwrap` failure) with std `thread/lifecycle.rs:251:14` |
| thread panicked | `0x56468fd` falls through (word `i64::MIN`) | drops the boxed payload through its vtable, then stores tag `0x42` |
| thread error | `0x56469f3` taken (inner tag byte `[packet+0x10]` != `0x44`) | copies the inner result unchanged to the output (`0x5646ad7`) |
| height mismatch | `0x5646a09` taken (`[state+0x28]` != expected height) | tag `0x3a`, `+8` state height, `+0x10` expected height; the state pointer goes to `0x5634bf0` (inferred drop) |
| no local checkpoint | `0x5646a41` taken (loader `0x59ffa30` result word `i64::MIN`) | `0x1680c10` with `node/src/gossip_config.rs:439:81` (`0x64aaf58`) |
| path clone allocation | `0x5646a83` taken | `0x141e264` |
| built byte mismatch | `0x5646bb7` taken (`[box+0xb9a]` != expected byte) | tag `0x43` |
| digest mismatch | `0x5646cad` falls through (32 computed bytes != 32 bytes at `r8`) | tag `0x3c`, computed bytes at `+1`, expected bytes at `+0x21`; the box goes to `0x5642360` and a `0x42c8`-byte deallocation |
| record allocation | `0x5646ea8` taken | `0x141e251` (`edi` 8, `esi` `0xb0`) |
| success | `0x5646cad` taken | tag `0x44` (`0x5646ef8`) |

Removing the listed edge makes the exit's site unreachable from the entry. The six result stores through the saved output pointer `r13` are the census at `+0`. `r13`'s only reaching definition is `0x56467ef mov r13, rdi`. Normal flow has one `ret` (`0x5646df6`) and one `ud2` (`0x5646fa2`). The 129 instructions outside it are unwind-only.

**Success path.** Seventeen instructions dominate the `0x44` store, in this order. The helper first calls `pthread_join` and checks its status. It then checks packet ownership and presence, the panic variant, the inner tag and the height. Next it calls the loader `0x59ffa30(out, stack argument 1, expected height)` and tests its `None`. It then calls the builder through slot `0x64e73a0` → `0x3c13610`. The builder receives the joined state pointer `[packet+0x18]`, a clone of the loader's path bytes and a copy of stack argument 1. The helper tests the byte at `+0xb9a`. It calls `0x4e46090(rsp+0x80, box, 1)` and then `0x41c5140(rsp+0x180, rsp+0x80)`. Inference: these compute the 32 bytes at `rsp+0x180`. It compares those 32 bytes and allocates `0xb0` bytes. The output holds:

- `+8`: the builder box, reloaded from `[rsp+0x48]`, whose only writer is `0x5646bc1` after the builder call.
- `+0x10..+0x30`: the four words returned by `0x59ffa30`. The first three are cloned as a byte string for the builder.
- `+0x30`: the `0xb0` allocation. Its words are 1 and 1, the thread's three result words `[packet+0x58]`, `[packet+0x60]` and `[packet+0x68]`, `0x80` bytes from `r9` and the expected height. Inference: this is an `Arc` allocation.

Reaching definitions (41 register and stack-slot checks) tie each compared value to its source. Examples: the height compare `0x5646a06` uses `0x564687a` (= `rdx`) against `0x56469fe` (`[[packet+0x18]+0x28]`). The byte compare uses `0x56467e9` (= `ecx`). The digest compare reloads `[rsp+0x58]`, whose only writer is `0x5646875` (= `r8`).

**Call site in the gossip startup future (`0x2ad9fcc`, slot `0x64e7388` → `0x56467d0`).** The window `0x2ad9e7a..0x2ad9fcc` is straight-line and contains one call, `0x25d3e50(rsp+0x50, F+0x548, [F+0x460])`. A symbolic tracker over it binds the arguments to the future `F`:

| Argument | Value |
| --- | --- |
| `rdx` expected height | qword `F+0x460` |
| `ecx` expected byte | byte `F+0x959`, zero-extended |
| `rsi` join handle | `rsp+0x70` = copy of `F+0x578..+0x590` |
| `r8` expected 32 bytes | `rsp+0x90` = copy of `F+0x508..+0x528` |
| `r9` | `rsp+0x350` = copy of `F+0x468..+0x4e8` |
| stack argument 1 | `rsp+0x100` = copy of `F+0x548..+0x578` |

The window itself stores only `F+0x95b`, `+0x95c` and `+0x95d`. After the call, `0x2ad9fd5` sends tag `0x44` to `0x2ada41c`; any other tag falls through to `0x2ad9fe3`. `F` means the poll's `self`. At the window, every reaching writer of `rbx` is `0x2ad7168 mov rbx, rsi` or a reload `mov rbx, [rsp+0x10]`. The only writer of `[rsp+0x10]` in the FDE is `0x2ad7185`, which stores entry `rsi`. Every predecessor-free root on the way is one of three alignment `nop`s or an entry of the twelve dispatch tables. Each of the twelve jumps satisfies the same `rbx` rule. Calls to the `_Unwind_Resume` PLT stub `0x63f0a50` (resolved through `.rela.plt`) are treated as non-returning.

Leads for the next step (direct `rbx`-based stores only): `F+0x460` at `0x2ad86b2`; `F+0x959` at `0x2ad8679`; `F+0x468..+0x4e8` at `0x2ad86c0..0x2ad8723`; `F+0x508..+0x528` at `0x2ad8d3a`/`0x2ad8d41`; `F+0x578..+0x590` at `0x2ad7d6c` and `0x2ad8f4e..0x2ad8f5c`. `F+0x548..+0x578` has no direct store and is filled through a pointer passed to a callee.

## Reproduce

From the repository root (Python 3.12.3, Capstone 5.0.7, repository `tools/fde_extents.py`):

```sh
python3 research/work-items/RE-012-node115-startup-join-selection-exits/verify.py
(cd research/work-items/RE-012-node115-startup-join-selection-exits && sha256sum -c MANIFEST.sha256)
```

The verifier checks the full digest. It parses program headers, `.rela.dyn`, `.rela.plt`, `.dynsym`/`.dynstr` and `.eh_frame`, then linearly decodes both FDEs without gaps. It re-derives `records.json` and fails if the stored file differs. `--write` regenerates it. Capstone 5.0.7 marks some SSE store destinations as read-only, so memory operand 0 of any instruction that is not read-only counts as a store, which is conservative. Ten controls patch one site in an in-memory copy, and the run checks that each is rejected for its intended reason. They change a result tag, redirect a branch onto the `0x3a` store, remove the byte test, write `r14` before the height compare and overwrite the saved digest pointer. They also retarget the builder slot, change the Location line, read the fourth argument from `+0x95a`, move the stack-argument buffer and add a store to `[rsp+0x10]`. The target is never executed or emulated; runtime is about 5 s.

## Implementation and comparison

No Rust implementation or byte comparison is claimed. A reconstruction of this join step must apply the checks in the order above. Its failure results must stay distinct: tags `0x42`, `0x3a`, `0x43` and `0x3c`, and the pass-through of the thread's own error. The missing local checkpoint must be a panic at `gossip_config.rs:439:81`, not an error value.

## Results and limitations

- `records.json` holds the exits with their required edges, the dominator chain, all 41 reaching-definition results, call targets, Locations, the call-site bindings, the dispatch tables with entry counts, the `rbx` proof and the control outcomes.
- Reachability excludes exception edges and assumes calls return, except `_Unwind_Resume`. Dispatch-table entry counts stop at the first entry that does not land on a decoded instruction. Callees are assumed to write only through their pointer arguments.
- `0x25d3e50` runs before the copies of `F+0x548` and `F+0x578`, so the bound values are the fields after it returns.
- Not established: what `0x59ffa30` selects for the height (see the RE-009 checkpoint packets), what `0x4e46090`/`0x41c5140` compute, the meaning of byte `F+0x959`/`+0xb9a`, which thread fills the packet, and what the poll does after a failed join. The strings near `0x2ada09f` (`removing unverified evm kvs checkpoint: `) and `0x2ada369` (a `WARN` template naming `checkpoint_dir`) are unverified leads for the failure path.
- Next bounded question: where do `F+0x460`, `F+0x959` and `F+0x508` come from at their writers `0x2ad86b2`, `0x2ad8679` and `0x2ad8d3a`? They could be a peer response or local configuration. Which thread is joined through the handle stored at `0x2ad8f4e..0x2ad8f5c`?
