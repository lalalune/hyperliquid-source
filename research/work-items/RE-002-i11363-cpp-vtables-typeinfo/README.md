# RE-002 #11363 · RocksDB 8.1.1 and Snappy C++ vtables and `type_info` in `.data.rel.ro` (node #115)

- **Issue:** Part of #11363 (parent #3929, delivery area 4 — sections outside `.text`: `[medium] C++ vtables and type info (63,240 bytes, RocksDB and snappy). No C++ build has been compared.`).
- **Component:** `foundation` (`dependency: native-libraries`).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Claim status:** Compiled-source data equality against freshly built Ubuntu GCC/G++ 13.3.0 `librocksdb.a` (`librocksdb-sys 0.11.0+8.1.1`) and `libsnappy.a` objects. Static parsing only; captured node binary is never executed.

## Bounded question and result

Can the freshly compiled RocksDB 8.1.1 + Snappy C++ objects (Ubuntu GCC/G++ 13.3.0-6ubuntu2~24.04.1, matching [RE-001-node115-rocksdb-rodata](../RE-001-node115-rocksdb-rodata/README.md)) reproduce the C++ vtables (`_ZTV*`) and RTTI `type_info` (`_ZTI*`) records in node #115 `.data.rel.ro`?

**Yes — 100% of all 720 C++ `type_info` objects and 394 C++ vtables (72,768 bytes total) match byte-for-byte outside dynamic relocation slots:**

| Category | Objects | Bytes | Registration status |
| --- | ---: | ---: | --- |
| C++ vtables (`R_X86_64_RELATIVE` only) | 361 | 49,968 | **Registered** in `research/data-windows/dep-native-libraries-cpp-vtables.json` |
| C++ vtables with `R_X86_64_64` (kind 1, e.g. `__cxa_pure_virtual`) | 33 | 7,592 | Verified in `records.json` (not registered: `compare_data` accepts `R_X86_64_RELATIVE` only) |
| C++ `type_info` (`_ZTI*`, `R_X86_64_64` libstdc++ vptr + `R_X86_64_RELATIVE` `_ZTS*`/base) | 720 | 15,208 | Verified in `records.json` (not registered: `compare_data` accepts `R_X86_64_RELATIVE` only) |
| **Total C++ RTTI + vtables matched** | **1,114** | **72,768** | **361 windows / 49,968 B registered, 0 overlaps** |

- **Independent binding:** Every `_ZTI*` object is bound by its `+8` `R_X86_64_RELATIVE` pointer to the NUL-terminated `_ZTS*` string in `.rodata` (stripping the Itanium internal-linkage `*` prefix). Every `_ZTV*` vtable is bound by its `+8` RTTI slot pointing to a verified `_ZTI*` object.
- **Virtual method target sanity:** All **6,146 / 6,146** `.text` `R_X86_64_RELATIVE` virtual-method pointers across the 394 vtables land on exact `.eh_frame_hdr` FDE start addresses.
- **Why 72,768 B exceeds the earlier 63,240 B estimate:** `RE-002-node115-data-objects/objects.tsv.xz` counted 378 vtable chunks (48,032 B) and 720 `type_info` objects (15,208 B), splitting multiple-inheritance vtables (e.g. `BytewiseComparatorImpl` at `0x64d7028`, `ReverseBytewiseComparatorImpl` at `0x64d7148`, `ComparatorWithU64TsImpl` at `0x64d7268`, each 288 B) and leaving 16 additional C++ vtables in generic `.data.rel.ro` categories. Scanning `.data.rel.ro` directly recovers all 394 complete GCC `_ZTV*` objects (57,560 B) and all 720 `_ZTI*` objects (15,208 B) with zero overlap against any existing data window.

## Reproduce and verify

```sh
python3 research/work-items/RE-002-i11363-cpp-vtables-typeinfo/verify.py
python3 -m unittest -v tests/test_i11363_cpp_vtables_typeinfo_115.py
(cd research/work-items/RE-002-i11363-cpp-vtables-typeinfo && sha256sum -c MANIFEST.sha256)
```

## Limits

- The 33 vtables containing `R_X86_64_64` (`__cxa_pure_virtual`) and the 720 `type_info` objects containing `R_X86_64_64` (`libstdc++.so.6` `__class_type_info` / `__si_class_type_info` / `__vmi_class_type_info`) are verified by `verify.py` against `.rela.dyn` and compiled GCC objects, but are not registered in `research/data-windows/` because `tools/byte_progress.py::compare_data` intentionally accepts only `R_X86_64_RELATIVE` (kind 8) slots.
- No acceptance gate is modified.
