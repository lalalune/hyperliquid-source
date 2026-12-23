RE-002 #11389: revm-inspector 41.0.0 `handler::inspect_log`, two copies in node #115
===

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Attribution: dependency-tagged (component `evm`, dependency `vendored-crates:revm-inspector`), not first-party credit.
  Unmodified crates.io source (`revm-inspector-41.0.0/src/handler.rs`, `fn inspect_log`, `#[inline(never)] #[cold]`).
- Result: 1 node115 window, a complete `.eh_frame` FDE and relocation-qualified: 428 bytes, 392 raw-equal, one
  compiled body, identical in two fresh builds (`offline.log`). Relocation values come from the compiler relocation
  records, not from node #115. The second copy, `0x5adf700`, fits the same body (relocation-qualified, 401
  raw-equal) but main registered it first (`node115-agy-evm-inspector-log-hook-5adf700`), so it is listed in
  `withdrawn.json` and not registered here.

| FDE start | bytes | raw-equal | reached from |
| --- | ---: | ---: | --- |
| `0x4328f00` | 428 | 392 | GOT slot `0x64ea6e8`, one call at `0x4340b4b` |
| `0x5adf700` (withdrawn, already registered) | 428 | 401 | GOT slot `0x64e4e48`, one call at `0x22d92ac` |

Observed: the body tests the interpreter action tag (`[rdi+0x110]`, returns for a `Return` action), clones the last
80-byte `Log` of the journal (`[rsi+0x278]` pointer, `[rsi+0x280]` length: topics `Vec<B256>`, `Bytes` through its
vtable clone, 20-byte address) and drops it again, which is `inspect_log` with an inspector whose `log_full` does
nothing. Both call sites sit in an instruction loop that tests `[reg+0x110] == 0x38` and `[reg+0x149]`
(`inspect_instructions`). Inference: both copies are instantiations for no-op inspectors on two node EVM types; which
node types they are is not established here.

Harness
---

`harness/` is the harness of `RE-002-i11389-revm-rand` (revm 41.0.0, ruint 1.20.0, alloy-primitives feature `rand`,
ThinLTO, `codegen-units = 3`, rustc 1.95.0, jemalloc) with two added calls of `InspectEvm::inspect_one_tx` on
`NoOpInspector` EVMs: one on the existing `EmptyDBTyped<Infallible>` context and one on a `&mut CacheDB<EmptyDB>` context.
Only the `&mut CacheDB<EmptyDB>` instantiation fits. Control (offline.log): the `EmptyDBTyped` instantiation alone gives
the same 428-byte body except for the context offset of `journal.logs` (`0x298`/`0x2a0` instead of `0x278`/`0x280`),
so it is rejected (390 and 399 raw-equal, not qualified); it is one of the 2 rejected same-name same-length bodies.

Reproduce
---

```
sh build.sh A; sh build.sh B
python3 -B census.py --generate A/x86_64-unknown-linux-gnu/release/deps B/x86_64-unknown-linux-gnu/release/deps
python3 -B census.py            # recompute from bodies.bin and the target
python3 tools/run_tests.py --only tests/test_dep_revm_inspect_log_115.py
```
