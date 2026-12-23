# RE-009 · Node #115 Archive Point-Read `Spawner::spawn_blocking` (`0x2b3ddb0`)

- **Component:** `storage` (`dependency: vendored-crates`, Tokio 1.53.1 + `tikv-jemallocator` 0.6.0)
- **Target:** `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (read-only; never executed).
- **Window:** Complete `.eh_frame` `.text` FDE `[0x2b3ddb0, 0x2b3e09b)` (`747 B`).

## Evidence

1. **Ownership & caller:** `0x2b3ddb0` is called solely from `0x2a191e0` (`storage` first-party `node115-fp-storage-archive-joins-2a191e0`) to spawn the blocking archive block point-read task (`0x6449510` task vtable, `0x2b2be60` `raw::poll`).
2. **Code comparison:** Offline deterministic double-build (`build.sh`, `rustc +1.95.0`, `-C opt-level=3 -C codegen-units=1 -C overflow-checks=yes -C lto=thin`) against vendored MIT `tokio 1.53.1` (`src/net-utils/vendor/tokio-1.53.1`, features `rt-multi-thread`, `parking_lot`, `sync`, `time`, `net`, `io-util`, `signal`, `process`, `fs`, `io-std`) and vendored MIT/Apache-2.0 `tikv-jemallocator 0.6.0` reproduces `bodies.bin` identically across runs `a` and `b`:
   - Extent: `747 / 747 B`
   - Raw-equal bytes: `663 / 747`
   - Relocation-masked bytes: `84 B` across `21` ELF relocations
   - Fixed (non-relocation) bytes equal: `663 / 663` (`0` non-relocation diffs, `relocation_qualified = true`)
3. **Negative controls:** All `663` single-bit fixed-byte flips, dropped-relocation controls (`21`), +1-byte shifted target window, and 1-byte truncated body fail closed.

## Inferred / Open Scope

- `Capture` (`48 B`, 44-byte active fields) and `Output` (`0x3d8 B` with `Drop`) in `harness/worker.rs` are stand-in layouts matching the observed closure capture and output sizes for the Tokio generic monomorphization.
- Dependency window only (`vendored-crates`); does not claim first-party credit or close the `storage` `identity` gate.

## Reproduction

```bash
python3 -B research/work-items/RE-009-node115-agy-storage-point-spawn/verify.py --rebuild --check
(cd research/work-items/RE-009-node115-agy-storage-point-spawn && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_agy_storage_point_spawn_115 -v
```
