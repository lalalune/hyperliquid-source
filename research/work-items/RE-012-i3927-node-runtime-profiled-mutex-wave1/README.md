# RE-012-i3927-node-runtime-profiled-mutex-wave1

Target: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope

Independent `#![forbid(unsafe_code)]` Rust `1.95.0` reconstruction (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, repo-vendored `parking_lot 0.12.3`) of **3 net-new complete `.eh_frame` FDEs (`+1,589 B` net-new `.text`, `0` non-reloc diffs, `0` overlaps)**:

1. `node115-fp-i3927-profiled-mutex-batch-remove-4fbc3c0` (`0x4fbc3c0..0x4fbc591`, `465 B`, `node-runtime`, `14` ELF relocs, `0` non-reloc diffs): profiled `parking_lot::Mutex` guard removing a batch of 40-byte keys and folding `v.saturating_add(1)` into a running maximum.
2. `node115-fp-i3927-profiled-mutex-arc-replace-4fbc5a0` (`0x4fbc5a0..0x4fbc7d2`, `562 B`, `node-runtime`, `23` ELF relocs, `0` non-reloc diffs): `ProfiledMutex<Arc<T>>::replace(new_val) -> Arc<T>`.
3. `node115-fp-i3922-profiled-mutex-arc-replace-2a35190` (`0x2a35190..0x2a353c2`, `562 B`, `evm-rpc`, `23` ELF relocs, `0` non-reloc diffs): `ProfiledMutex<Arc<T>>::replace(new_val) -> Arc<T>`.

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-012-i3927-node-runtime-profiled-mutex-wave1/verify.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-012-i3927-node-runtime-profiled-mutex-wave1/verify.py --rebuild --double-build
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest tests/test_node_runtime_i3927_profiled_mutex_wave1_115.py
(cd research/work-items/RE-012-i3927-node-runtime-profiled-mutex-wave1 && sha256sum -c MANIFEST.sha256)
```
