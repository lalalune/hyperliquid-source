# RE-011-i3917-bridge-fde-wave2

Clean-room `#![forbid(unsafe_code)]` Rust `1.95.0` ThinLTO + `tikv-jemallocator = "=0.6.0"` compiled-byte reconstruction and zero-peeking relocation placement for **5 previously uncompared first-party `bridge` (`#3917`) drop-glue FDEs (`792 B`)** in Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Matched `#115` FDEs (`5 / 5` = `792 B`, `775 / 792 B = 97.85%` raw-equal, `21 / 26` relocs placed, `0` non-reloc diffs)

| Window ID | `#115` VA Range | Bytes | Relocs Placed | Raw-Equal | Semantic Role |
|---|---:|---:|---:|---:|---|
| `node115-i3917-bridge-w2-53d9300` | `0x53d9300..0x53d9373` | `115` | `4/5` | `112/115` (`97.39%`) | `drop_in_place::<DepositVotes72>` (`L1Map` at `+0x28`, `96 B` `VecDeque` stride) |
| `node115-i3917-bridge-w2-4df1300` | `0x4df1300..0x4df1378` | `120` | `4/5` | `117/120` (`97.50%`) | `drop_in_place::<Option<DepositVotes72>>` (`tag == 2` `None` niche, outlined `BTreeMap::drop`) |
| `node115-i3917-bridge-w2-5255360` | `0x5255360..0x52553de` | `126` | `4/6` | `118/126` (`93.65%`) | `btree_map::IntoIter::<EthEventId, DepositVotes72>::drop` |
| `node115-i3917-bridge-w2-3d02a90` | `0x3d02a90..0x3d02b65` | `213` | `4/5` | `210/213` (`98.59%`) | `drop_in_place::<Option<DepositVotes72>>` (inlined `BTreeMap::drop` calling `IntoIter::drop`) |
| `node115-i3917-bridge-w2-3d00060` | `0x3d00060..0x3d0013a` | `218` | `5/5` | `218/218` (`100.00%`) | `drop_in_place::<Option<L1Map<BridgeReqKey, InnerVal64>>>` (`0x8000000000000001` `None` niche) |

## Zero-Peeking Relocation Witnesses

All `21` placed relocations are computed strictly from ELF `.rela.dyn`/`.rela.plt` metadata and existing non-`bridge` (`foundation`) registered windows in `byte_progress.load_registry(ROOT)` — never by peeking target `.text` bytes:
- `_rjem_sdallocx@got` (`0x64df4a0`): unique `R_X86_64_RELATIVE` slot in `.rela.dyn` for `node115-native-w3-tls-0320` (`0x635de30`).
- `panic_in_cleanup@got` (`0x64df4c0`): unique `R_X86_64_RELATIVE` slot in `.rela.dyn` for `node115-std-1680cab` (`0x1680cab`).
- `_Unwind_Resume@plt` (`0x63f0a50`): `.plt` slot resolved from `.rela.plt` + `.dynsym`.
- Registered `foundation` helper witnesses: `node115-upper-twin-5250060` (`0x5250060`), `node115-w20-sysroot-mono-51dde40` (`0x51dde40`), `node115-rsc-393cba0` (`0x393cba0`), `node115-rsc-4590880` (`0x4590880`), `node115-rsc-393b100` (`0x393b100`).
- The `5` unresolved internal helper callees (`0x585b2c0` × 2, `0x458cd30`, `0x51ba1d0`, `0x51c0ca0`) remain honestly masked in `comparison.json`.

## Verification & Controls

- Deterministic double-build (`--double-build`): two independent offline-locked `cargo +1.95.0 rustc --release --offline --locked` ThinLTO builds produce byte-identical `unlinked.bin` and `placed.bin`.
- Clean-room unit tests (`--test-rust`): `2/2` layout and drop-behavior tests pass under `cargo +1.95.0 test --offline --locked`.
- Negative controls: `21/21` `+8 B` target-VA shift controls rejected, `5/5` 1-bit flip controls rejected, `5/5` byte-reversal controls rejected.
- Staged `byte_progress.load_coverage` verification: zero VA overlap with all registered `node115` windows and exact `5/5` relocation-qualified (`775/792 B` raw-equal, `0` non-reloc diffs) accounting.

```bash
python3 -O research/work-items/RE-011-i3917-bridge-fde-wave2/verify.py --double-build --test-rust
python3 -O -m unittest -v tests/test_bridge_i3917_fde_wave2_115.py
```
