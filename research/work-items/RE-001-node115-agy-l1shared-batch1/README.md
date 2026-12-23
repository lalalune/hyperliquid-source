# RE-001-node115-agy-l1shared-batch1

Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), component `l1-shared` (`#3914`), Batch 1: **5 complete, disjoint `.eh_frame` FDEs (`+3,452 B`, `3,308/3,452 B` raw-equal = `95.83%`, `40` verified 4-byte RELA fields, `0` non-relocation byte differences)**.

## Matched Windows

| #115 FDE Range | Size | Raw Equal | Non-Reloc Eq | Relocs | Lane | Window ID |
|---|---:|---:|---:|---:|---|---|
| `0x3dd47d0..0x3dd4b12` | 834 B | 805/834 | 802/802 | 8 | `rust-alloc` | `node115-agy-l1shared-collect-3dd47d0` |
| `0x5b86f80..0x5b872c2` | 834 B | 809/834 | 802/802 | 8 | `rust-alloc` | `node115-agy-l1shared-collect-5b86f80` |
| `0x3dbb3a0..0x3dbb6af` | 783 B | 752/783 | 751/751 | 8 | `rust-alloc` | `node115-agy-l1shared-collect-3dbb3a0` |
| `0x4194c60..0x4194e50` | 496 B | 466/496 | 464/464 | 8 | `vendored-crates` | `node115-agy-l1shared-collect-seq-4194c60` |
| `0x412c4c0..0x412c6b9` | 505 B | 476/505 | 473/473 | 8 | `vendored-crates` | `node115-agy-l1shared-collect-seq-412c4c0` |

## Provenance & Controls

- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)` on Linux x86-64 (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`).
- **Clean-room sources (`0` crates.io registry dependencies):**
  - `probe_collect/`: std-only `L1Map` ten-key collector probe (`Vec<&K>::from_iter` for 40 B, 272 B, and 64 B compact row strides) with Rust unit tests.
  - `probe_cseq/`: `#![forbid(unsafe_code)]` probe using vendored `rmp 0.8.14`, `rmp-serde 1.3.0`, `serde 1.0.229`, and `tikv-jemallocator 0.6.0` under `src/` via `[patch.crates-io]` for `Serializer::collect_seq` over `L1Map<NoVoter, ()>` (`Vec<u8>` and `&mut BufWriter<File>`), with Rust unit tests.
- **Determinism & negative controls:** `verify.py` builds both probes twice in fresh temporary directories (asserting byte-identical `bodies.bin` and `records.json`), runs `cargo +1.95.0 test --offline --locked`, verifies exact `.eh_frame` FDE boundaries and GOT/PLT32 relocation targets, and rejects 1-bit unmasked flips, every omitted relocation, `-1 B` shifted relocations, and truncated bodies.
- Neither `artifacts/node/115/hl-node` nor any compiled release probe is executed.

## Reproduce

```bash
python3 -B research/work-items/RE-001-node115-agy-l1shared-batch1/verify.py --offline-only
python3 -B research/work-items/RE-001-node115-agy-l1shared-batch1/verify.py --self-test
python3 -B -m unittest tests.test_agy_l1shared_batch1_115 -v
```
