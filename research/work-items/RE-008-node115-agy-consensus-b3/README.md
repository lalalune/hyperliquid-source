# RE-008-node115-agy-consensus-b3 — Consensus `Tracker::max_rounds` `0x595c600` (+1,321 B raw-equal)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)` (edition 2024, `#![forbid(unsafe_code)]`, `-Copt-level=3 -Coverflow-checks=yes -Clto=thin`).
Zero `unsafe`, zero crates.io dependencies, pure `std`-only independent clean-room Rust reconstruction. Never executes `hl-node`.

## Matched Open Consensus FDE

| Address | Size | Semantics | Non-reloc diffs | Audited relocs | Unwind (`unwind_compare_115.py`) |
|---|---:|---|---:|---:|---|
| `0x595c600..0x595cb29` | 1,321 B | `Tracker::max_rounds`: `.iter().map(\|(k, _)\| k).max().copied().unwrap_or(0)` across two `L1Map<u64, V>` tables (`32 B` and `64 B` entries) | 0 / 1,305 | 4 (`0x51364e0` x2, `0x5140210` x2) | `equal` |

## Verification

```bash
python3 -B research/work-items/RE-008-node115-agy-consensus-b3/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_agy_consensus_b3_115.py
sha256sum -c research/work-items/RE-008-node115-agy-consensus-b3/MANIFEST.sha256
```
