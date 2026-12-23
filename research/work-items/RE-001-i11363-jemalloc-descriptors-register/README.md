# RE-001 #11363 · Register the 81 source-built jemalloc `.data.rel.ro` descriptor windows (18,736 B)

- **Issue:** Part of #11363 (parent #3929, delivery area 4 — sections outside `.text`).
- **Component:** `foundation` (`dependency: native-libraries`).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Claim status:** Registers the 81 complete jemalloc `ctl` descriptor objects (`0x64da4c0..0x64df190`, **18,736 bytes**, **939 `R_X86_64_RELATIVE` relocations**) proven by [RE-001-i11363-w17-jemalloc-descriptor-bytes](../RE-001-i11363-w17-jemalloc-descriptor-bytes/README.md) as authenticated data windows in `research/data-windows/dep-native-libraries-jemalloc-descriptors.json`.

## Summary

Rebuilding the vendored `tikv-jemalloc-sys` `src/ctl.c` descriptor declarations twice sequentially with Ubuntu GCC 13.3.0 (`-std=c11 -O0 -fPIC -fdata-sections -fno-merge-constants -c`) reproduces the exact `w17` object SHA-256 bit-for-bit. Extracting all 81 `.data.rel.ro` descriptor sections into `compiled.bin` (18,736 B) and pairing every slot with its authenticated `.rela.dyn` `R_X86_64_RELATIVE` entry passes `tools/byte_progress.py::compare_data` on all 81/81 objects with zero overlaps against existing windows.

## Reproduce and verify

```sh
python3 research/work-items/RE-001-i11363-jemalloc-descriptors-register/verify.py
python3 -m unittest -v tests/test_i11363_jemalloc_descriptors_register_115.py
(cd research/work-items/RE-001-i11363-jemalloc-descriptors-register && sha256sum -c MANIFEST.sha256)
```
