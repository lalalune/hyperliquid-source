# RE-001 (#3906): Node #115 First-Party `foundation` Core-Logic Wave 1

- **Target:** `artifacts/node/115/hl-node` (Linux x86-64 node `#115`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, `105,896,032` bytes).
- **Toolchain:** Pinned offline `rustc +1.95.0` (`edition = "2024"`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 1`, `-C relocation-model=pie`, `tikv-jemallocator = "0.6"`).
- **Reproducibility:** Double-build verified across two independent fresh target directories (`verify.py --double-build`), producing byte-identical `bodies.bin` (`sha256 = ce83a64f3a1356f3bc802d5fac550b2aff2e34dadd34d5c799eb3c779638e42e`).

## Newly Matched Uncovered First-Party `foundation` FDEs (`5` FDEs, `1345` B, `0` Non-Relocation Diffs)

| Target FDE | Size | Source Anchor | Non-Reloc Exact | Relocs |
| --- | ---: | --- | ---: | ---: |
| `0x14c2a40..0x14c2b4c` | 268 B | `base/src/lazy_mutex.rs:46:17` (`LazyLockId::run`, 3-`Option<String>` closure) | 220/220 (0 diffs) | 12 (48 B) |
| `0x14c2b50..0x14c2c47` | 247 B | `base/src/lazy_mutex.rs:46:17` (`LazyLockId::run`, 2-`Option<String>` closure) | 203/203 (0 diffs) | 11 (44 B) |
| `0x14c3b30..0x14c3c86` | 342 B | `base/src/liner.rs:28:38` (`Liner::new` with `LazyLock` flush period) | 278/278 (0 diffs) | 16 (64 B) |
| `0x36aaf10..0x36aaff6` | 230 B | `base/src/wallet.rs:38:55` (heap-backed payload -> sign -> op) | 182/182 (0 diffs) | 12 (48 B) |
| `0x3d37d70..0x3d37e72` | 258 B | `base/src/wallet.rs:38:55` (checked marker/number -> sign -> op) | 214/214 (0 diffs) | 11 (44 B) |
| **Total** | **1345 B** | **5 uncovered first-party `foundation` FDEs** | **1097/1097 (0 diffs)** | **62 (248 B)** |

## Negative Controls (`verify.py --self-test`)

- `bit_flip_rejected`: `5/5`
- `reloc_shift_rejected`: `5/5`
- `bad_kind_rejected`: `5/5`
- `truncation_rejected`: `5/5`
