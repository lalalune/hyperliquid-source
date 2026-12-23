# RE-012: node115 revm Evm drop glue 0x563a360, layout localized (partial, not matched)

Component: node-runtime part list (lane node-runtime-p02, issue 3927). Owner of the code: dependency
revm (revm-context drop glue instantiated for the hl EVM types); caller 0x547e630 is an assets lead.
Target: Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

This packet **localizes** the type layout behind `0x563a360..0x563a526` (454 B). It does **not** match:
the best model is 449 B. No window is registered.

## Observations (offline.log)

- `0x563a360` is `drop_in_place` of `revm_context::evm::Evm<Context<BlockEnv, TxEnv, CfgEnv, DB, Journal<DB>, (), LocalContext>, ..>`
  with the Context drop inlined: TxEnv drop at +0xe0, `CfgEnv.gas_params` Arc at +0x250, journal at +0x270,
  `LocalContext` (Option<String> +0x3a0, Rc +0x3b8), context error +0x3c0, instruction table Box (0xa00 B) +0x3e0,
  frame stack Vec of 512 B elements +0x410.
- The model (`model/`, revm 40.0.3 / revm-context 18.0.3 from the RE-002-node115-thinlto-wave2-census w2b lockfile,
  jemalloc, thin LTO, default 16 units, rustc 1.95.0) instantiates the same drop for a drop-free DB `PadDb<K>([u64; K])`.
  With revm-context feature `memory_limit` and K = 3, the sequence of every `[rbx + off]` operand equals the target.
  K = 1, 2, 4, 5, 6, 8 do not, and without `memory_limit` no K does (control in offline.log).
- Remaining difference: 16 normalized lines, all in the `precompile_error_message` Option<String> check. The target
  tests `cap == isize::MIN` and `cap == 0` separately (`movabs r15` hoisted); the model merges them
  (`neg/jo/jae`, and `test/jle` in the cleanup pad). The target standalone LocalContext drop `0x5637990` (109 B) has
  the separate form; the model binary has two 97 B merged copies and one 109 B separate copy.
- codegen-units 1 keeps the Context drop out of line (106 B model function), as in the other target Evm drop `0x29efc10`.

## Inferences

- The node EVM DB type is 24 bytes and drop-free (three pointers or integers), and revm-context is built with
  `memory_limit` (CfgEnv grows from 104 to 112 B, which also moves cfg ahead of the journal in the field order).
- The leftover is a per-codegen-unit optimization difference, not a type difference.

## Unknowns

- Which unit arrangement keeps the LocalContext check unmerged inside the Evm drop. LocalContext drop glue is a
  local copy in the Evm drop unit (`-Zprint-mono-items`, diagnostic only), so moving it out is not a simple fix.
- The real DB type name and the inspector / precompile types (they leave no trace in this function).

## Reproduce

```sh
(cd research/work-items/RE-012-node115-node-runtime-revm-evm-drop-layout/model && \
  CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$TMPDIR/rvp cargo +1.95.0 build --release --locked)
python3 research/work-items/RE-012-node115-node-runtime-revm-evm-drop-layout/compare.py --model $TMPDIR/rvp/release/rv40
```
