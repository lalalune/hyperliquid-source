# RE-002 #11363 · Wave 1 data-object registration from 5 compiled #115 harnesses

- **Component ID**: `RE-002` (whole-ELF non-`.text` data sections, issue #11363, parent #3929).
- **Target**: Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` (ThinLTO, `-C save-temps`, `-C linker=/usr/bin/true`, vendored `--remap-path-prefix` matching #115 `z_vendor/*`).
- **Claim status**: observation (compiled ELF `.o` data sections paired through relocation-qualified functions in #115 `.text`, verified 100% raw-equal and relocation-qualified via `tools/byte_progress.py::compare_data`). No captured binary was executed; no gate was flipped.

## Result

Registered **9,290 new raw-equal data windows (+257,347 bytes, 3,788 `R_X86_64_RELATIVE` relocations, 0 overlaps)** into `research/data-windows/i11363-data-objects-harnesses-w1.json`:

| Section | New windows | New raw-equal bytes | Notes |
| --- | ---: | ---: | --- |
| `.rodata` | 7,202 | **188,117** | Includes 124 PC32 jump tables (5,660 B) + strings/constants/tables |
| `.data.rel.ro` | 2,060 | **68,888** | 3,788 `R_X86_64_RELATIVE` pointer slots (zero-filled; addends match `.rela.dyn` 1:1) |
| `.data` | 28 | **342** | Excludes the 5 `.data` statics (34,141 B) registered in `RE-002-i11363-data-k256-std-statics` |
| **Total** | **9,290** | **257,347** | **100% raw-equal & relocation-qualified** |

### By compiled harness

| Harness | New windows | New bytes |
| --- | ---: | ---: |
| `alt-action-deserializers-harness` | 4,371 | 117,863 |
| `i3929-h2-tracing-log-census-harness` | 2,275 | 71,045 |
| `node115-thinlto-std-vendor-census-sv2` | 1,647 | 46,020 |
| `alt-exchange-book-records-harness` | 754 | 13,839 |
| `node115-vendor-census-build1` | 243 | 8,580 |

## Reproduce & verify (offline, zero compiler required)

```sh
python3 -B research/work-items/RE-002-i11363-data-objects-harnesses-w1/verify.py
(cd research/work-items/RE-002-i11363-data-objects-harnesses-w1 && sha256sum -c MANIFEST.sha256)
python3 -m unittest -v tests/test_i11363_data_objects_harnesses_w1_115.py
python3 tools/byte_window_overlaps.py
```

Raw verification output is pinned in `offline.log`.
