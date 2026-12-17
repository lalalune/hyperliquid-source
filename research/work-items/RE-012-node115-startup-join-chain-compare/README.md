# RE-012: node #115's startup join compares the local chain byte directly with the built state's `+0xb9a`

- Component ID: `node-runtime` (issue #3927, task RE-012). Answers the next question of
  [the join input sources](../RE-012-node115-startup-join-input-sources/README.md): does the join helper
  `0x56467d0` compare `F+0x959` (the local `GossipConfigInner.chain`) with `[box+0xb9a]` directly, or
  with a byte it re-derives from the decoded peer vector, and at which exit?
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: repository `b2809dc3d`. New code is MIT; no external or unlicensed
  source was used.
- Claim status: **observation** for every hop below; `verify.py` re-derives each from the pinned ELF
  with the flow engine of the sibling packet (store writers carry their decoded source operand, every
  register hop is bound to the use instruction's role). This includes the state builder's copy of
  the input's first `0xba0` bytes into the returned box. That hop was first cited from
  [RE-017-node115-joined-replay-head-pair](../RE-017-node115-joined-replay-head-pair/README.md) and
  [RE-016-state-materialize-3c2e860-115](../RE-016-state-materialize-3c2e860-115/README.md); the
  re-derivation agrees with both. **Cited, not re-derived here:** the helper's other exits
  ([RE-012-node115-startup-join-selection-exits](../RE-012-node115-startup-join-selection-exits/README.md)).
  **Inference:** that the thread main receives the `0x40`-byte closure box (std `Box<dyn FnOnce>`), and
  the `Locus.chn` name for state `+0xb9a` (from RE-015/RE-008 packets).
- Scope included and excluded: included are the poll's join call `0x2ad9fcc` and its argument load;
  the join helper FDE `0x56467d0..0x56471a8` (530 instructions, normal flow) from entry to the chain
  compare and its exit; the thread main `0x2dd68b0..0x2dd6ab8` on normal flow; the spawn helper
  `0x2d46f90..0x2d4770e` for the packet and closure allocations. Also included, on normal flow: the
  builder FDE `0x3c13610..0x3c136ed` and the materializer FDE `0x3c2e860..0x3c2f45b`, for the head
  bytes `[0, 0xba0)`. Excluded: the rest of the materializer's output, the decoder `0x4bacee0`, the
  panic (landing-pad) path of the thread main, and runtime behaviour.

## Result

**Directly, once, at exit `0x5646bb7` (tag `0x43`).**

| Step | Observation |
| --- | --- |
| Poll call site | `0x2ad9fcc` calls slot `0x64e7388` (RELATIVE to `0x56467d0`). Its `ecx` has one reaching definition, `0x2ad9ec1 movzx ecx, byte ptr [rbx + 0x959]`, which reads exactly `F+0x959`; the cross-poll writer of that byte is `store 0x2ad8679 [0x959/1] <- cl` (the local chain store of the sibling packet). |
| Argument to compare | In the helper, `0x56467e9 mov r15d, ecx` is the only definition of `r15` reaching `0x5646ba8 cmp byte ptr [rax + 0xb9a], r15b`, and `ecx` there reaches only from the function entry. The compare is the **only** instruction that reads that `r15` definition on normal flow. No byte is re-derived from it. |
| Compared byte | `rax` at the compare is the return value of `0x5646ba2 call [0x64e73a0]` (RELATIVE to the state builder `0x3c13610`). Its `rdi` is `r12 = [rax + 0x18]` (`0x5646881`) with `rax = [rsp+0x38]`, written by `0x56467fd` from `movups xmm0, [rsi]`: the second word of the join-handle argument, i.e. the shared packet. |
| Exit | `cmp; mov; mov; jne 0x5646c37` is straight-line; `0x5646c37 mov byte ptr [r13], 0x43` has the `jne` as its only predecessor and `r13 = rdi` (the output) from `0x56467ef`. Equality falls through to `0x5646bb9` (the digest step). |
| Packet `+0x18` | The thread main stores `[rsp]` to `[r12+0x10]` (`0x2dd6988`), `r12 = [closure+0x20]`; `[rsp]` is `[rsp+0x90..+0xa0]`, written by the body call `0x2dd6913` (slot `0x64e86b0` to `0x4d99190`, output `rsp+0x90`). The body writes output `+0 = 0x44` and `+8 =` the decoder `0x4bacee0` value when the decoder returns tag 9. |
| Same packet | The spawn helper allocates `0x78` bytes (`0x2d4719f`, slot `0x64df480`), spills it to `[rsp+0x10]` and `[rsp+0x70]`; `[rsp+0x70]` becomes closure-box `+0x20` (`0x2d472ed`, box from the `0x40`-byte allocation `0x2d472c3`), and `[rsp+0x10]` becomes handle word 1 (`0x2d4739c mov [r14+8], rax`, `r14 = rdi`). |
| Builder `0x3c13610` | Prologue: two pushes, then `0x42c8` bytes of frame (four probed pages, then `0x2c8`). The epilogue adds back `0x42c8`. No other non-call instruction on normal flow writes `rsp`, so each frame address in the body is relative to one `rsp`. `0x3c13665` calls slot `0x64e9630` (RELATIVE to `0x3c2e860`) with `rdi = rsp` and `rsi =` the builder's input. Nothing writes the input's first `0xba0` bytes before that call. `0x3c13670` allocates `0x42c8` bytes; a null result goes to the allocation-failure call and `ud2`. `0x3c13689` is `memcpy(box, rsp, 0x42c8)`. At that copy, `[rsp, rsp+0xba0)` was last written by the materializer call on every path. The copy dominates the only `ret`. After it the code is a straight line with no memory store; its one call frees the input (`rdi =` input, `rsi = 0x27a8`, slot `0x64df4a0`). `rax` at the `ret` is the box. |
| Materializer `0x3c2e860` | Six pushes and `0x3c88` bytes of frame, matched by the epilogue; no other non-call `rsp` writer. Every store and copy destination on normal flow resolves to the frame, the input or the output. `0x3c2f00a` is `memcpy(out, in, 0xba0)` through `r13`. Nothing writes `in[0, 0xba0)` between entry and that copy. At the only `ret`, `out[0, 0xba0)` was last written by that copy on every path. In the whole FDE, that copy is the only store or copy into `out[0, 0xba0)`, and nothing stores or copies into `in[0, 0xba0)`. `rax` at the `ret` is `out`. |

So the helper compares the local chain byte `F+0x959` with byte `+0xb9a` of the box the builder makes
from the decode thread's value (the peer vector `F+0x448`, decoded by `0x4bacee0`). By the builder and
materializer rows, the box's first `0xba0` bytes are the decoded state's own. So `[box+0xb9a]` is the
decoded peer state's `+0xb9a` byte (`Locus.chn` in the RE-015/RE-008 naming), carried verbatim; the
helper derives no other byte from the peer vector for this check. A mismatch returns tag `0x43`; it is
checked after the height (`0x3a`) and the local-checkpoint load and before the digest (`0x3c`).

## Reproduce

```
python3 research/work-items/RE-012-node115-startup-join-chain-compare/verify.py        # checks records.json
python3 research/work-items/RE-012-node115-startup-join-chain-compare/verify.py --write # regenerates it
(cd research/work-items/RE-012-node115-startup-join-chain-compare && sha256sum -c MANIFEST.sha256)
```

`verify.py` loads the engine from `../RE-012-node115-startup-join-input-sources/verify.py` only if its
SHA-256 is `12fb39c4...cadf07`, authenticates the target digest and re-derives `records.json`. It then
runs 22 corruption controls that must each be rejected for the stated reason.

- Join route: `r15` from `edx`; a second use of the chain register; the compare at `+0xb9b`; the
  mismatch tag `0x44`; the builder input from packet `+0x20`; a moved builder slot; the poll passing
  `F+0x95a`; the thread main storing at packet `+0x18`; closure `+0x20` from `rcx`.
- Builder: a moved materializer slot; the materializer input from `rcx`; a store into the input
  before the call; the box copied from the input; a `0xb90`-byte box copy; the input returned
  instead of the box; a `push` in the body; a prologue `8` bytes short of the epilogue.
- Materializer: a `0xb90`-byte head copy; the copy written through `rbp` or read through `r15`; a
  store into the input head; a prologue `8` bytes larger than the epilogue.

Runtime is about 32 s.

## Evidence

- `verify.py` — needs `capstone`, `tools/fde_extents.py` and the pinned sibling engine.
- `records.json` — generated: call-site, compare, exit, thread-main, spawn, builder and materializer
  hops, and control outcomes.
- `MANIFEST.sha256` — sha256 of `README.md`, `verify.py`, `records.json`.

## Implementation and comparison

`src/node-runtime/src/connections/startup.rs` (`EvmCheckpointHome::restore_admitted`) already applies
this order: after the worker join and the height check it calls `GossipStateRestore::build`, compares
the chain that `build` reports for the restored state (`+0xb9a`) with the expected chain, returns
`NodeError::Chain` on mismatch, and only then checks the digest; `src/hl-node/tests/gossip_checkpoint.rs`
exercises the chain case. This packet supplies the binary evidence for that shape: one direct compare,
no re-derived byte, distinct tag `0x43`. The caller in `src/hl-node/src/cli.rs` (`restore_state`)
passes `self.config.chain` of its `&GossipConfigInner`, the same source as #115's `F+0x959`. No code
change is made.

## Results and limitations

- Established: the chain argument is compared exactly once and directly; the compared memory byte is
  `+0xb9a` of the builder's result for packet `+0x18`; packet `+0x18` is the decode thread's value; the
  exit is tag `0x43` through the output pointer. The builder's result carries the first `0xba0` bytes
  of its input unchanged.
- Assumptions: calls return normally unless `_Unwind_Resume`; stores through unresolved bases do not
  alias the frame (as in the sibling engine; the materializer has none). For the builder hop:
  - `memcpy` copies exactly its length.
  - A callee writes through a pointer argument only at or above that pointer. The walks therefore
    treat such a call as a writer of everything above the pointer.
  - The deallocation call at `0x3c13699` writes nothing that the box could alias. It receives the
    input pointer, not the box.
- Not covered: what `0x4bacee0` decodes beyond its tag-9 value word, and the panic path of the thread
  main (landing pad `0x2dd6a54`), which stores the panic payload with `+0x58 = i64::MIN` and is routed by
  the helper to its "thread panicked" exit.
