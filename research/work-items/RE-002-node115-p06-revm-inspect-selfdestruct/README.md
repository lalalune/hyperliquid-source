RE-002 #3906: revm-inspector 41.0.0 `handler::inspect_selfdestruct`, node #115 `0x5adf8b0` (1 byte)
===

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (read as data, never executed).
- Attribution: dependency-tagged (component `evm`, dependency `vendored-crates:revm-inspector`), not first-party credit.
  Unmodified crates.io source, `revm-inspector-41.0.0/src/handler.rs`, `fn inspect_selfdestruct`
  (`#[inline(never)] #[cold]`).
- Result: 1 node115 window, 1 byte (`ret`), a complete `.eh_frame` FDE, raw-equal, no relocations. The body comes
  from two fresh builds of the unchanged harness of
  [RE-002-i11389-revm-inspect-log](../RE-002-i11389-revm-inspect-log/README.md) (`build.sh` builds that directory).

Why this window is named `inspect_selfdestruct`
---

A lone `ret` fits any empty function, so the name rests on the caller, which `census.py` checks in #115 on every run
(`caller()`):

- Observed: `.rela.dyn` holds `0x5adf8b0` in exactly one slot, `0x64e4e50`. The only `call [rip+..]` through that slot
  in `.text` is at `0x22d9450`, and no `call`/`jmp rel32` reaches `0x5adf8b0`.
- Observed: `0x22d9450` lies in the FDE `0x22d9070..0x22d949c`, which
  [RE-002-node115-dep-vendored-crates-revm-inspector-proof](../RE-002-node115-dep-vendored-crates-revm-inspector-proof/README.md)
  shows is an `inspect_instructions` instance (its loop calls `inspect_log` `0x5adf700` through the neighbouring slot
  `0x64e4e48`). At entry `mov r14,rsi` keeps the context (rdi is the `InterpreterAction` return slot).
- Observed: after the loop, `movzx eax,[r15+0x110]` / `mov byte [r15+0x110],0x38` is `take_next_action` (0x38 =
  `None`), then `cmp al,3; je 0x22d9448`; that block sets `rsi = rsp+0x10`, `rdi = r14` and calls the slot.
  `InstructionResult::SelfDestruct` is 3 (`Stop = 1, Return, SelfDestruct` in revm-interpreter 41.0.0), and the
  source after the loop is `if let Return(result) = &next_action { if result.result == SelfDestruct {
  inspect_selfdestruct(context, &mut inspector) } }`: the same test and the same two arguments.
- Inference: with a no-op inspector, `inspect_selfdestruct` only reads the journal and calls an empty
  `Inspector::selfdestruct`, so it compiles to `ret`. The harness agrees: both of its instances are 1-byte `ret`
  functions (`offline.log`, `nm`).
- Observed in the harness: no code calls them; their only relocations are `.eh_frame` entries (control in
  `offline.log`). Inference: inside one codegen unit LLVM deletes a call to a side-effect-free function; #115 keeps
  it because the callee sat in another unit. The harness does not reproduce the caller `0x22d9070` (its
  `inspect_instructions` bodies are 332 bytes against 1,068), and this packet makes no claim about it.

Limits
---

- Which node EVM types instantiate this copy is not established (as in the inspect-log packet).
- The second `inspect_instructions` copy near `0x433e7a0` has no GOT call into a `ret`-only function; it is not
  examined further here. Unwind records are not compared.

Reproduce
---

```
sh build.sh A; sh build.sh B
python3 -B census.py --generate A/x86_64-unknown-linux-gnu/release/deps B/x86_64-unknown-linux-gnu/release/deps
python3 -B census.py            # recompute from bodies.bin, records.json and the target (includes the caller check)
python3 -B ctrl.py A/x86_64-unknown-linux-gnu/release/deps    # relocations that name inspect_selfdestruct
python3 tools/run_tests.py --only tests/test_dep_revm_inspect_selfdestruct_115.py
```
