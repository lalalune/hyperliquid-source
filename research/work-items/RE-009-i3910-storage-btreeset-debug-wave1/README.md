# RE-009-i3910-storage-btreeset-debug-wave1

Zero-external-dependency, `#![forbid(unsafe_code)]`, clean-room Rust `1.95.0` (`-C opt-level=3 -C overflow-checks=yes -C lto=thin -C codegen-units=1`) compiled-byte reconstruction of **3 previously uncompared first-party `storage` (`#3910`) FDEs (`+543 B`)** in Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Matched Windows (`3 / 3`, `543 B`, `0` non-relocation differences)

| Target VA Range | Length | Non-Reloc Equal | Masked Relocs | Reconstructed Symbol / Semantics |
|---|---:|---:|---:|---|
| `0x23377f0..0x23378a5` | `181 B` | `169 / 169 B` (`0` diffs) | `3` (`12 B`) | `<BTreeSet<String> as core::fmt::Debug>::fmt` (CGU 1) |
| `0x457dcf0..0x457dda5` | `181 B` | `169 / 169 B` (`0` diffs) | `3` (`12 B`) | `<BTreeSet<String> as core::fmt::Debug>::fmt` (CGU 2) |
| `0x5431b10..0x5431bc5` | `181 B` | `169 / 169 B` (`0` diffs) | `3` (`12 B`) | `<BTreeSet<String> as core::fmt::Debug>::fmt` (CGU 3) |

- **Total**: `3` strictly disjoint `storage` FDEs (`+543 B`, shrinking unclaimed `storage` FDEs from `23 -> 20`), `507 / 507` non-relocation bytes exact (`0` diffs), `9` relocations (`"{"`, `"}"`, and `DebugSet::entries` per CGU) honestly masked.

## Reproducibility & Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-009-i3910-storage-btreeset-debug-wave1/rebuild.py --rebuild --double-build --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_storage_i3910_btreeset_debug_wave1_115.py
```
