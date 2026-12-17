# RE-015 / #3921: which source gives the meta refresh loop polled at `0x2a6a7e0`?

- Component: `info-api`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: **partial**. The rebuilt poll is 191 instructions against 192. It differs from the node
  only in where one 8-instruction block is placed (17 changed lines in `offline.log`).
  No byte window is registered and no progress gate is requested.

| FDE | Bytes | Harness symbol | Instructions (node / rebuilt) | Changed lines |
| --- | ---: | --- | --- | ---: |
| `0x2a6a7e0..0x2a6ab14` | 820 | `info_server::meta_loop::{{closure}}` | 192 / 191 | 17 |

## Observed in the node

- The poll belongs to a 176-byte (`0xb0`) future. It is boxed by `0x2a90f00` (see
  RE-001-node115-foundation-scheduled). The future holds two `Arc`s at `+0` and `+8` and its
  state byte at `+0x10`.
- The jump table at `0x603110` sends state 0 to `0x2a6a9ba`, which writes `10.0` (`0x4024000000000000`)
  and polls `0x2a90a50`. So the loop **sleeps first**. State 3 waits on that sleep, state 4 on the query.
- After the sleep, the poll stores `&arc0.field` (`[arc0] + 0xdd8`) at `+0x18` and `&arc1` (`rbx+8`) at `+0x20`.
  It then polls `0x2a6a660`, the query that boxes an async-trait future with the 20-byte literal
  `outcome_meta_compute` (`0x604ea9`). `0x2a6a660` is already registered (`node115-fp-w9-info-api-2a6a660`).
- The 80-byte reply goes into a 96-byte `ArcInner` (strong 1, weak 1). Only after that allocation is
  the saved field pointer read back. It is passed with the new `Arc` and a stack
  `(file, len 0x2a, line 0x346)` record to `0x29db050`, with `edx = 0` and the Location `0x64463a0`
  (`info_server/src/abci_state_info_handler.rs`, 838:41). The lock id is at `field + 0x130`.
- Unwind paths drop the query future (`0x2aa8b30`), the sleep future (`0x2abccf0`) and the unplaced
  `ArcInner` (`0x2ac8bc0`). Then both `Arc`s are released, each with its own terminate pad.

## Model (harness/)

```rust
Box::pin(async move {
    loop {
        sleep_seconds(10.0).await;
        state.slot.store(Arc::new(outcome_meta(&api).await));
    }
})
```

`store` is the `#[track_caller]` form from RE-001-node115-foundation-lock-shared/driver.rs, but it
takes the `Arc` instead of building it. The sleep is the matched `sleep_seconds` / `wait` pair
from `src/net-utils/src/tcp/listener.rs` on the vendored tokio 1.53.1. The query, the lock scope,
`State`, `Api` and `Meta` are stand-ins with the observed layouts. Their bodies are not compared.

## What the controls decided (offline.log)

| Variant | Changed lines |
| --- | ---: |
| final | 17 |
| query before sleep in the loop body | 51 |
| `Arc::new` inside `store` (the field pointer is then read before the allocation) | 26 |
| lock scope stand-in marked `#[inline(never)]` (preemptible instance, called through the GOT) | 21 |
| stand-in drops that cannot unwind (the terminate pads merge and move) | 28 |
| `async fn` with two `Arc` parameters instead of an `async move` block | 72 |
| query as a plain `fn` returning `impl Future` | 17 |
| loop body as `match sleep_seconds(10.0).await { () => store(..) }` | 17 |
| `codegen-units = 256` for the workspace | 20 |
| diagnostic only: final source with LLVM branch folding off (`-C llvm-args=-disable-branch-fold`) | 9 |

## Unresolved

- The node puts the query poll block (`0x2a6a825`, also the state-4 resume) before its ready path,
  and the re-arm block ends in `jmp 0x2a6a825`. The rebuild lets the re-arm block fall into the poll
  block and jumps back with `jno`. Scratch runs that did not change this (not in the log):
  `while true`, a `let slot` binding, `.into()` in place of `Arc::new`, a reborrowed `api`,
  the query in its own module, a captured `Ctx` struct, `let () =` on the sleep, `while let () =`,
  `for () in repeat(())`, `Slot::store(&state.slot, ..)`, `state.as_ref()`, rebinding the captures,
  binding the `Meta` or the `Arc` in a `let`, and `codegen-units` 1 or 16 (all no better than 17).
- Inference (scratch MIR dumps of the rebuild, not in the log): the move is made by LLVM branch
  folding (Control Flow Optimizer). Before that pass the poll block sits right
  after the noreturn `panic_const_async_fn_resumed_panic` block. It ends with `jmp` to its ready check
  because rustc emits the poll landing pad between the poll block and its normal destination. A block
  that cannot fall through and follows a block that cannot fall through is moved after a predecessor
  that jumps to it, here the re-arm block. With branch folding off (`diag_no_branch_fold`, 9 lines)
  the poll block sits where the node has it. The 9 lines that remain are the landing pad at
  `0x2a6a815`, which then lands later in the function. So in the node, branch folding did not move
  the poll block. The source or compiler difference that causes this is not known.
- The stand-in scope must be too large to inline, but it must not be `#[inline(never)]`. The real
  scope body (2,410 bytes) is not reproduced here.
- Type and function names are inferred. The column of the caller Location (41) is not checked.

## Reproduce

```sh
(cd research/work-items/RE-015-node115-info-api-meta-refresh-loop && sha256sum -c MANIFEST.sha256)
bash research/work-items/RE-015-node115-info-api-meta-refresh-loop/reproduce.sh
python3 -m unittest tests.test_info_api_meta_refresh_loop_115 -v
```

## Superseded (2026-12-17)

0x2a6a7e0 was rebuilt by commit 5f4d2375f5 (another info-api worker): the remaining block-placement
residue described above goes away when the crate is compiled with edition 2024. This packet stays as the
record of the partial result and its negative controls; it registers no window and its counts are unchanged.
