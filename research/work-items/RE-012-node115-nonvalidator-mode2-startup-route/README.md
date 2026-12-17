# RE-012: which startup arm does node #115 `run-non-validator` take before the engine builder?

- Component ID: `node-runtime` (issue #3927, task RE-012); first bounded step "CLI mode to checkpoint selection and storage initialization".
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: repository `deced99b0d84b428922b462becbb12f25383f968`. No external or unlicensed source was used.
- Claim status: instruction bytes, jump tables, relocations, Location records, FDE extents, the control-flow partition and the byte carry are observations re-derived by `verify.py`. The command name for tag 2, the "future" and "engine builder" labels and the roles of `0x2af45f0`, `0x595aff0` and `0x5a69e60` are reused from the cited packets or are inferences, as marked.
- Scope included: the tag-2 executor branch `0x2ae45b7..0x2ae4627`; the mode-byte carry in poller `0x2aeaef0` (`0x2aeaf5e..0x2aeaf6d`, `0x2aebb0a..0x2aec151`); the whole dispatch, both arms and the exits of the startup future `0x2af0660` (FDE `0x2af0660..0x2af45e1`); the poller from the `0x2af0660` call to the engine-builder call `0x2aec3ef`. Scope excluded: the body of `0x2af45f0` beyond four cited anchors, `0x2ad7140`, the builder `0x5a6bfb0` body, the poller before `0x2aebb0a` except its entry copy, the second executor/poller pair (`0x2cde430` / `0x2cb6500` / `0x2cbbbe0`), runtime behaviour. No gate change.

## Result

On the `run-non-validator` route the startup future `0x2af0660` never constructs or polls the `0x2b41b70` startup state machine, so the local state-file loader `0x3c12800` reached at `0x2b41f2d` is **not** on this route. The route is:

| Step | Observation (all VAs linked, before load bias) |
| --- | --- |
| CLI tag 2 | Executor table `0x60411c[0]` selects `0x2ae45b7`. Straight-line code with no branch or call stores byte 2 at parent `+0x248` (`0x2ae4604`) and calls poller `0x2aeaef0` with `rdi = parent+0x220` (`0x2ae461d..0x2ae4627`). Tag 2 is `run-non-validator` per the [command target table](../RE-012-node115-cli-command-target-table/README.md). |
| Mode carry | The verifier's byte tracker follows poller byte `+0x28` (= parent `+0x248`) through the entry copy to `+0x38`, the setter-argument copies `+0xb8`, `+0x100`, `+0x140`, the future argument `+0xb10`, stack `+0x320` and `+0x1728`. At `0x2aec151`, `rsi = S+0x1728`, so the mode byte is input byte `+0` of `0x2af0660`. This re-derives the carry first reported by [RE-008-startup-check-flag-115](../RE-008-startup-check-flag-115/README.md). |
| Mode test | `0x2af0660` keeps `rbx = rsi` (`0x2af06a1`), dispatches on byte `+0x21` through the five-entry table `0x6042a8` (`0x2af06bb`, `0x2af37fb`, `0x2af3808`, `0x2af074c`, `0x2af071d`; a sixth entry would be the inner table base `0x6042bc` loaded at `0x2af0762`). State 0 executes `movzx edx,[rbx]; cmp dl,2; jne 0x2af07eb` (`0x2af06c2`, `0x2af06d9`). |
| Mode-2 arm | Over-approximate normal-flow reachability (both edges of every branch, every call assumed to return) from `0x2af06e2` and from the state-4 resume `0x2af071d` visits 80 instructions, no indirect jump and no address outside the FDE. It contains the only direct call to `0x2af45f0` (`0x2af072f`), not the only call to `0x2b41b70` (`0x2af0a5f`) nor the inner resume entry `0x2af0a45`. The non-2 arm from `0x2af07eb` (1,922 instructions) contains `0x2af0a5f` and not `0x2af072f`. |
| Arm states | The only normal-flow store to the state byte is `0x2af2438 mov [rbx+0x21], al`; the arm reaches it only from `0x2af0747` after `mov al,4` (pending) and `0x2af07e6` after `mov al,1` (complete). The `mov al,3` at `0x2af2436` and the landing-pad store of 2 at `0x2af45bc` are outside the arm. State 4 resumes at `0x2af071d`, which re-polls `0x2af45f0`. Thus no execution that enters this arm moves to state 3. |
| Result transfer | `0x2af45f0` writes into `O = rsp+0x5f0`. Tag 2 is pending. Otherwise `0x2af079c` copies `0x3b8` bytes to `rsp+0x2158`, `0x2af07a5` drops the inner future, `0x2af07aa` loads `r14 = [rsp+0x24d8]` (`= O+0x380`), the checker is called, and `0x2af07da` copies the `0x3b8` bytes to `[rsp]`, which holds the caller's output pointer `r15` saved at `0x2af0783`. No instruction on the arm writes `r15` before that save or `[rsp..rsp+8]` before its reload. Both copies resolve to the `memcpy` import. |
| Poller handoff | `0x2aec151` passes `rdi = rsp+0x3e0`. After a non-2 tag, `0x2aec184` loads `rbp = [rsp+0x760]` (`0x3e0 + 0x380`). On every normal-flow path from `0x2aec18c` to `0x2aec3e9` (101 instructions, including the once-cell branch at `0x2aee6a0`) no instruction writes `rbp`. `0x2aec3e9` moves `rbp` to `rdi` and `0x2aec3ef` calls slot `0x64e7440`, `R_X86_64_RELATIVE` `0x5a6bfb0`. |

The verifier re-checks four anchors from [RE-009-node115-startup-result-task-state](../RE-009-node115-startup-result-task-state/README.md): `0x2af45f0` polls `0x2ad7140` (`0x2af4d07`), keeps its completed result `+0x30` (`0x2af4d51`, `0x2af523a`) and writes it to `O+0x380` (`0x2af5c28`). [RE-012-node115-joined-state-provenance](../RE-012-node115-joined-state-provenance/README.md) binds that `0x2ad7140` result word to the box returned by the state builder `0x3c13610` through the thread-join helper `0x56467d0`. Combined, and under the cited packets' assumptions, the engine builder's first argument on this route is that joined-thread builder box, not the box from `0x3c12800`, which reads `{root}/hyperliquid_data/abci_state.rmp` ([restore input pair](../RE-017-node115-restore-input-pair/README.md)).

## Side effects and failure exits on the mode-2 arm and handoff

Ordered normal flow of `0x2af0660` state 0 with mode 2:

1. Reads input `+0x20` into future `+0x22`, sets `+0x23 = 1`, then clears it. Clones the `Arc` whose pointer is the first word of `[input+0x10]` (`lock inc` at `0x2af06e9`). If the strong count overflows, `jle 0x2af397f` reaches `ud2` (abort).
2. Initializes the inner future at `+0x28`. It writes `+0x28 = 0x8000000000000000`, `+0x40` (input `+0x18`), `+0x48` (the cloned `Arc`) and bytes `+0x1128 = 1`, `+0x1129 = input+0x20` and `+0x112a = 0`.
3. Polls `0x2af45f0`. Its network, gossip, checkpoint and thread effects belong to that body and are mapped elsewhere ([catch-up initial state](../RE-008-catchup-initial-state-115/README.md), [gossip state admission](../RE-012-node115-gossip-state-admission/README.md)). A result tag of 2 writes output tag 2 (`0x2af073e`), stores state 4 and returns.
4. On completion, copies the result and drops the inner future through `0x2ac2bf0`. It calls slot `0x64e7468` → `0x595aff0` with `edi = future+0x22` and `rsi = [O+0x380]+0x18`. That body passes the name record `0x64b6818` (`node_metadata`) to a path helper and reads it through a data cache with Location `base/src/data_cache.rs:97:9`. It compares `rsi` with a decoded value, and its mismatch template `0x431d79` begins `unexpected state hardfork version: `. The verifier pins these call-site instructions, names and strings. The inference is that the check reads `node_metadata` and compares the restored state's hardfork version. The helper and decoder bodies are not analysed.
5. A nonzero checker result jumps to `0x2af3815`. It formats the length-prefixed template `0x43bcbc` `failed to validate hardfork version: {}`, calls `panic_fmt` (slot `0x64df6b8` → `0x1680e80`) with Location `node/src/startup.rs:60:21` (`0x6448100`), and then reaches `ud2` at `0x2af397f`.
6. Otherwise, copies `0x3b8` bytes to the caller's output, clears `+0x23`, stores state 1 and returns.
7. Re-entry in state 1 or 2 panics through slots `0x64e1368` → `0x1681e60` / `0x64e1360` → `0x1681e80` with Location `node/src/startup.rs:43:15` (`0x64480e8`), the source position of this async function. An unwind through the future stores state 2 at `0x2af45bc` before `_Unwind_Resume`.

Poller handoff (`0x2aec156..0x2aec3ef`): tag 2 stores 3 to the byte at `r15` and leaves through `0x2aec9fd` (pending). Otherwise, it copies the `0x380`-byte prefix and drops any still-live state of the completed future (`+0x1749` arms 0/3/4; none apply after state 1). On first use it initializes once-cell `0x64f01d8` (`Once::call` `0x5c87d50` at `0x2aee6e1`), then calls slot `0x64e7438` → `0x5a6dd30` with a stack record holding the box word. Before the builder call it copies `0xb70` bytes from poller `+0xb30`. `0x5a6dd30` and the builder bodies are not analysed here.

The verifier also shows that `0x5a69e60` (`node/src/visor_time_lock.rs`, called at `0x2aebe8a` with `rsi = S+0x140`, a mode-byte copy) only reads through that pointer (`cmp byte [rbx],2` at `0x5a69f02`). It never stores the pointer, pushes it or passes it to a call. The function also formats the root cell `0x64f06c0` (slot `0x64e0918`) with template `0x435d62`, `{}` followed by `/hyperliquid_data/spawn_visor_time_lock_alerter`. It uses Location `node/src/visor_time_lock.rs:46:53` and the suffix `.json`. The inference is that the poller performs a visor time-lock file check before `0x2af0660`. That observation is limited to the pinned strings and call shape.

## Correction to an earlier packet

[RE-012-node115-nonvalidator-checkpoint-storage-chain](../RE-012-node115-nonvalidator-checkpoint-storage-chain/README.md), step 3, joins `run-non-validator` to `0x2b41b70` and its loader call `0x3c12800` at `0x2b41f2d`. The instruction bytes it pins are correct, but tag 2 does not take that join. With mode byte 2 the future takes the `0x2af45f0` arm, and the partition above shows that `0x2af0a5f` is unreachable from it. The `0x2b41b70` arm is entered only with an input byte other than 2. [RE-008-parent-mode-bytes-115](../RE-008-parent-mode-bytes-115/README.md) finds 1 (tag 3, `run-validator`), and [RE-008-startup-check-flag-115](../RE-008-startup-check-flag-115/README.md) then sends bit 0 to the join path, not the loader. None of the cited packets identifies a CLI tag whose mode byte reaches the `0x3c12800` call; that remains open. Its step 4 handoff (`+0x380` → `rbp` → `0x5a6bfb0`) still holds and is strengthened here by the path-complete `rbp` check.

## Reproduce

From the repository root (Python 3.12.3, Capstone 5.0.7, repository `tools/fde_extents.py`):

```sh
python3 research/work-items/RE-012-node115-nonvalidator-mode2-startup-route/verify.py
(cd research/work-items/RE-012-node115-nonvalidator-mode2-startup-route && sha256sum -c MANIFEST.sha256)
```

The verifier checks the full target digest. It parses program headers, `.rela.dyn`, `.dynsym`/`.dynstr` and `.eh_frame`, requires six FDE starts and decodes four whole FDEs (`0x2ae41e0`, `0x2aeaef0`, `0x2af0660`, `0x5a69e60`) linearly with Capstone, with gap-free decoding required. It re-derives every value in `records.json` and fails if the stored file differs. `--write` regenerates it deterministically. Ten corruption controls each patch one site in an in-memory copy: the mode immediate, table entry 4, a pending jump redirected into the non-2 arm, an `rbp` write on the handoff path, the `+0x380` copy displacement, the carry displacement, the builder relocation addend, a Location line, a store through the visor-check pointer and an extra `0x2b41b70` call on the arm. All ten are rejected, and their reasons are recorded. The target is never executed or emulated; runtime is about 6 s.

## Implementation and comparison

No Rust implementation or byte comparison is claimed. The result constrains the reconstructed startup: a `run-non-validator` entry point must obtain its initial state through the `0x2af45f0` path (state from `0x2ad7140`), then apply the hardfork-version check and the panic at `startup.rs:60:21` before building engines. It must not substitute the local `abci_state.rmp` loader as this mode's source.

## Results and limitations

- Machine-readable results are in `records.json`: the carry trace and the 10 calls inside its window, with pointer arguments into the poller state; the arm and non-arm sizes (80 / 1,922 instructions); the stored state values {4, 1}; the 101-instruction handoff path and its 7 calls; the exits and control outcomes.
- The byte tracker processes `0x2aebb0a..0x2aec151` linearly, covering both arms of in-window branches. It models calls as clobbering caller-saved registers only. Their memory effects through the listed pointer arguments are assumptions, except for `0x5a69e60`, which is checked. The gap from `0x2aeaf6d` to `0x2aebb0a` inherits RE-008's assumption that poller `+0x38` is not rewritten.
- Reachability excludes exception edges. Landing pads are entered only by unwinding.
- Assumptions include ordinary SysV callee-saved `rbp`/`rbx`/`r15` behaviour and no aliasing writes by callees into the tracked state bytes.
- Not established: what `0x2ad7140` requests from peers, which local checkpoint row `0x59ffa30` selects inside `0x56467d0`, the builder's storage initialization and the second executor/poller pair.
- Next bounded question: in `0x56467d0`, how do the joined thread's result tag (`0x44`), the height comparison `[state+0x28] == rdx` and the `0x59ffa30` row lookup select the checkpoint that `0x3c13610` materializes for this route? What are the failure tags `0x3a`/`0x42`/`0x43`?
