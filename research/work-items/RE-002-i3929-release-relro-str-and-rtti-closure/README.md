# RE-002 · Node #115 `.data.rel.ro` Relocation Classification (93.13%) & 100% C++ RTTI Provenance Closure

Issue #3929 (Node #115 acceptance audit — Release Requirements #3 and #4: complete `.data.rel.ro` relocation accounting and C++ library provenance closure).
Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

1. How do all `52,267` dynamic relocations inside `.data.rel.ro` (`51,345` `R_X86_64_RELATIVE` + `922` `R_X86_64_64`) break down by structural record class?
2. Which exact C++ libraries account for all `720` C++ RTTI descriptors in node #115?

Measured directly from authenticated `artifacts/node/115/hl-node` by [relro_rtti_audit.py](relro_rtti_audit.py) and preserved in [records.json](records.json):

### 1. `.data.rel.ro` complete relocation classification (`52,267 / 52,267` = 100%, `93.13%` structurally decoded)

| `.data.rel.ro` relocation class | Slots | % of 52,267 |
| --- | ---: | ---: |
| `.text` exact FDE-entry pointers (vtables, function tables, trait objects) | 28,236 | 54.02% |
| `.rodata` Rust `&'static str` UTF-8 fat-pointer slices (`[ptr, len]`) | 9,510 | 18.19% |
| `.rodata` Rust `core::panic::Location<'static>` structs (`[ptr, len, line, col]`) | 8,475 | 16.21% |
| `R_X86_64_64` external C++ ABI slots (`720` RTTI vtables, `181` `__cxa_pure_virtual`, `21` stdlib refs) | 922 | 1.76% |
| `.data.rel.ro -> .data.rel.ro` self-pointers targeting C++ RTTI descriptors | 813 | 1.56% |
| `.rodata` C++ RTTI `_ZTS*` mangled type-name pointers | 720 | 1.38% |
| **Subtotal structurally decoded** | **48,676** | **93.13%** |
| `.rodata` remaining binary/non-UTF-8 data pointers | 1,623 | 3.11% |
| `.data.rel.ro -> .data.rel.ro` remaining self-pointers | 1,397 | 2.67% |
| `.data.rel.ro -> .data` writable static pointers | 571 | 1.09% |
| **Total `.data.rel.ro` dynamic relocations** | **52,267** | **100.00%** |

- Within `.data.rel.ro -> .rodata` pointers alone: **`18,705 / 20,328` (`92.0159%`)** are decoded into Rust `&'static str` slices (`9,510`), `core::panic::Location` (`8,475`), and C++ RTTI names (`720`).

### 2. 100.00% C++ RTTI Library Provenance (`720 / 720`, `0` unknown)

| C++ library origin | RTTI descriptors | % of 720 |
| --- | ---: | ---: |
| `rocksdb::*` | **706** | 98.06% |
| `libstdc++` STL/ABI (`std::_Mutex_base`, `std::_Sp_counted_*`, `std::thread::_State_impl`, `std::_Bind`, fn ptrs) | **10** | 1.39% |
| `snappy::*` (`Sink`, `Source`, `ByteArraySource`, `UncheckedByteArraySink`) | **4** | 0.56% |
| Unknown C++ libraries | **0** | 0.00% |
| **Total** | **720** | **100.00%** |

This proves from the binary's complete C++ RTTI table that **RocksDB + Snappy** (plus standard `libstdc++`) is the sole C++ codebase linked into node #115.

## Controls and limits

1. Pure-Python parser ([relro_rtti_audit.py](relro_rtti_audit.py)) authenticates `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in place without executing the captured binary.
2. **Negative & corruption controls** (`relro_rtti_audit.py --self-test` and `tests/test_audit_i8595_relro_str_rtti_115.py`): rejects altered relocation total, breakdown sum drift, unknown C++ RTTI library, altered Snappy RTTI count, altered `Location` count, and altered target SHA-256 (6/6 fail closed).
3. **Limits:** `&'static str` detection (`9,510` slots) checks `[.rodata ptr, len]` UTF-8 printable slices without verifying every static Rust type signature; C++ RTTI provenance bounds polymorphic C++ classes and does not exclude non-RTTI C libraries (such as OpenSSL/zstd/lz4/secp256k1).

## Offline replay

```bash
p=research/work-items/RE-002-i3929-release-relro-str-and-rtti-closure
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/relro_rtti_audit.py" --self-test
python3 -m unittest -v tests/test_audit_i8595_relro_str_rtti_115.py
```

Raw replay output is preserved in [offline.log](offline.log).
