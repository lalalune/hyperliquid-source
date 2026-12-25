# RE-002 #11363 · All 755 C++ `type_info`, kind-1 vtable, and `DW.ref` objects with named `R_X86_64_64` slots

- **Issue:** Part of #11363 (Next step 1: named `R_X86_64_64` support in `tools/byte_progress.py` and registration of all 755 C++ RTTI/vtable/`DW.ref` input sections).
- **Component:** `foundation` (`dependency: native-libraries`).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Compiler:** `g++ (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0`, compiled from vendored RocksDB 8.1.1 + Snappy via `RE-002-i11363-rela-dyn-rocksdb-vtables/build.sh`. Static parsing only; captured node binary is never executed.

## Result

With authenticated named `R_X86_64_64` (`kind=1`, verified against `.dynsym` + `.dynstr` + `.rela.dyn`) added to `tools/byte_progress.py::compare_data`, **100% of all 924 `R_X86_64_64` dynamic relocation slots in node #115** across **755 input sections (`22,816 B`)** are registered raw-equal with zero overlap:

| Category | Section | Objects | Bytes | Named `R_X86_64_64` slots |
| --- | --- | ---: | ---: | ---: |
| C++ `type_info` (`_ZTI*`) | `.data.rel.ro` | 720 | 15,208 | 730 |
| C++ vtables with `__cxa_pure_virtual` / libstdc++ methods (`_ZTV*`) | `.data.rel.ro` | 33 | 7,592 | 192 |
| `DW.ref.__gxx_personality_v0`, `DW.ref._ZTISt9exception` | `.data` | 2 | 16 | 2 |
| **Total** | | **755** | **22,816** | **924 / 924 (100%)** |

## Reproduce and verify

```sh
python3 -O -B research/work-items/RE-002-i11363-cpp-typeinfo-named-relocs/verify.py
python3 -O -B -m unittest tests.test_i11363_cpp_typeinfo_named_relocs_115 tests.test_node115_data_windows tests.test_i11363_cpp_vtables_typeinfo_115 -v
(cd research/work-items/RE-002-i11363-cpp-typeinfo-named-relocs && sha256sum -c MANIFEST.sha256)
```
