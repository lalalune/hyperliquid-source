# RE-009 · ABCI visor_abci_state save wrapper 0x2c7d760 matched

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `abci` stays incomplete. This packet registers 489 new bytes (one window). It changes no gate.

## Observations (committed output: offline.log, compiled.json)

- The FDE body at `0x2c7d760` is 489 B (0x1e9). It is the only caller-side wrapper of the RE-009 state-writer copy `0x26a55a0` (packet `RE-009-node115-abci-state-writer-copies`). Its single call site `0x2d26530` passes the Location `l1/src/abci/engine.rs:316:46`.
- The probe in `probe/` (crate `l1`, writer crate `fu` copied unchanged from the state-writer packet, crate `app` instantiates) compiled with rustc 1.95.0, thin LTO, 16 codegen units gives a 489 B `l1::save_named` that is relocation-qualified against `0x2c7d760`: 405 of 405 non-relocation bytes equal, 84 relocation bytes. A census over every 489 B FDE finds only `0x2c7d760`.
- All 21 relocation fields are bound in `record.py`: the GOT slot of the lazy static (`0x64f06c0`), std `Once::call` `0x5c87d50`, `format_inner` `0x141e3a0`, the two Display thunks `0x24a7c50` (`&str`) and `0x2b7bf20` (`String`), the writer `0x26a55a0`, `unwrap_failed` `0x1680c30`, jemalloc sdallocx, `_Unwind_Resume`, `panic_in_cleanup`, and the .rodata bytes `rmp`, `json`, the rustc 1.95 compact format templates for `{}.{}` and `{}/hyperliquid_data/{}`, and the unwrap panic message. Three .data.rel.ro references (Once closure vtable and data, anyhow Error Debug vtable) are recorded by destination only.
- Two negative controls, each a one-line change in `l1/src/lib.rs`, give no relocation-qualified body: binding the extension with `let ext` before the first `format!` (489 B, not relocation-qualified) and dropping `repr(C)` on `Env` so rustc moves `home` to offset 0 (485 B).

## Inferences

- The node source has a track_caller generic wrapper of the shape `write_value(value, &data_path(name)).unwrap()` with `data_path` inlined: the extension is chosen inline inside the first `format!` (rmp for `abci_state`, json otherwise), then the path is `{home}/hyperliquid_data/{file}`, where `home` is a `String` at offset 0x18 of a lazily initialised static whose Once state sits at +0x50.
- The probe names (`Env`, `head`, `tail`, `save_named`, `data_path`) are placeholders; only layout and control flow are evidenced. The serialised type is a stand-in `V`; it is not part of this body (it reaches only `0x26a55a0`).

## Unknowns

- Real names of the static and of the wrapper, and the type serialised at engine.rs:316.
- Sibling wrappers `0x2c7e4d0` (node.rs:303), `0x57d1dc0` and `0x57d2200` belong to other lanes and are not compared here.

## Reproduce

```
python3 research/work-items/RE-009-node115-abci-save-named-wrapper/record.py --out /tmp/snv
python3 -m unittest tests/test_abci_save_named_wrapper_115.py
```

Needs rustc and cargo 1.95.0 and the crates pinned in `probe/Cargo.lock`. Nothing executes the node binary.
