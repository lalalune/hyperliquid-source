# RE-012 #3927: Node Runtime Collection-Iterator Wave 1 (`0x5b8daf0`, `0x5b76970`)

- **Target:** Linux x86-64 `artifacts/node/115/hl-node` (`105,896,032` bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Scope:** Reconstruct two previously uncovered complete `.eh_frame` FDEs (`+948 B` net-new `.text`, `12` ELF relocations, `0` non-relocation byte differences, `2/2` exact `.eh_frame` `zPLR` CFI and LSDA matches, `0` live overlaps) using 100% repo-vendored `#![forbid(unsafe_code)]` Rust 1.95.0 (`tikv-jemallocator =0.6.0`, `lto = "thin"`, `overflow-checks = true`, `codegen-units = 16`).

## Matched FDEs

| Window ID | Component | Node #115 VA Range | Size | Raw-Equal | Relocs | Non-Reloc Diffs | CFI + LSDA |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| `node115-fp-i3927-l1map-iter-values-collect-5b8daf0` | `node-runtime` | `0x5b8daf0..0x5b8dcee` | 510 B | 486 B | 7 | 0 | Exact (`zPLR`) |
| `node115-fp-i3927-slice-filter-map-collect-5b76970` | `foundation` | `0x5b76970..0x5b76b26` | 438 B | 422 B | 5 | 0 | Exact (`zPLR`) |
| **Total** | | | **948 B** | **908 B** | **12** | **0** | **2/2 Exact** |

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest tests/test_node_runtime_i3927_iter_wave1_115.py
```

- Builds offline and locked with an empty `CARGO_HOME` and stripped `RUSTFLAGS` / `CARGO_ENCODED_RUSTFLAGS`.
- Confirms bit-identical deterministic double-build (`bodies.bin` and `records.json`).
- Runs `cargo test --offline --locked --bin node_runtime_iter_wave1` (`3 passed; 0 failed`).
- Runs 4 binary non-relocation byte-flip controls and 2 compiled source negative controls (`swap_l1map_iter_variants`, `shift_bigitem_field_offset`), confirming every control is rejected fail-closed.
- Leaves all acceptance gates in `research/progress.json` unchanged (`Part of #3927`).
