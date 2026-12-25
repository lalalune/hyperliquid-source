# RE-002 / #11391: node #115 native C and C++ object flag set and crate feature pairs

- Component ID: `foundation` (build provenance; settles `hardening.cxx_objects`, `native.cc_flags`, `allocator.crate`, and removes `"the C and C++ object flag set"` from `reproduce.unresolved_inputs` in `RE-002-node115-build-plan/build-plan.json`).
- Target: Linux x86-64 node #115, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: `45bdeafe4ff102700e1fd6186ba8396f6b380345`.
- Native toolchain: `gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0` (Ubuntu 24.04 `noble-updates`, GNU binutils 2.42, glibc 2.39).
- Claim status: observation (90 controlled offline builds across two independent build roots, plus direct ELF inspection) and scoped inferences for the statically linked C/C++ native libraries. No byte window, coverage denominator, or component acceptance gate is added.

## Question

`RE-002-node115-build-plan/build-plan.json` previously left `"the C and C++ object flag set"` in `reproduce.unresolved_inputs`, kept `hardening.cxx_objects` awaiting a matched rebuild at the candidate flag set, and listed `allocator.crate` without controlled feature pairs. Under issue #11391's closing rule ("every build setting in the table is exact, or inferred with a pair of builds, or marked as unknowable with a reason"), which C and C++ compiler flags, Ubuntu hardening defaults, and native `-sys` crate features reproduce node #115's statically linked native code while their alternatives do not?

## Answer

1. **All statically linked native code in node #115 is already 100% raw-equal**: all **12,353** `native-libraries` windows (**7,132,888 / 7,132,888 bytes**), all **9,094** `endbr64` FDEs in the binary (0 uncompared), and all **12,347** FDEs in `[0x5d0ed60, 0x63f0a00)` (0 uncompared) are already matched.
2. **Exact C/C++ flag set inferred from one-setting-at-a-time pair builds** across five vendored upstream libraries (RocksDB 8.1.1 C++17, Snappy C++11, bzip2 1.0.8 C, secp256k1-sys 0.10.0 C, and tikv-jemalloc-sys 0.6.1 / jemalloc 5.3.0 C) under Ubuntu 24.04 `GCC 13.3.0-6ubuntu2~24.04.1`:
   - **Optimization**: `-O3` (`cc-rs` Cargo release default). Switching to `-O2` loses 398 FDEs (-330 KB) in Suite A and 159 FDEs (-228 KB) in jemalloc; `-O1` and `-Os` lose 1,278 and 1,255 FDEs.
   - **Ubuntu 24.04 GCC hardening defaults (all three individually distinguished)**:
     - `-fcf-protection=full` (Intel CET `endbr64`): `-fcf-protection=none` loses 954 FDEs in Suite A and 489 FDEs in jemalloc (0 gained).
     - `-fstack-protector-strong`: `-fno-stack-protector` loses 428 / 406 FDEs; basic `-fstack-protector` loses 274 FDEs (0 gained); `-fstack-protector-all` loses 873 / 411 FDEs.
     - **`-D_FORTIFY_SOURCE=3` (specifically level 3, not 2 and not 0)**: `-D_FORTIFY_SOURCE=2` loses **22 FDEs (-27 KB)** in RocksDB/Snappy (including `0x5d3f210`, `0x5f01f10`) and **2 FDEs (-26 KB)** in jemalloc (`0x6349be0` `malloc_conf_init_helper`, `0x635c6d0` `_rjem_je_sdallocx_default`, 0 gained); `-D_FORTIFY_SOURCE=0` loses **27 FDEs** in Suite A and **3 FDEs (-39 KB)** in jemalloc (`0x63577f0` `_rjem_mallocx`, 0 gained). All 7 fortified libc imports in `#115` `.dynsym` (`__fprintf_chk`, `__memcpy_chk`, `__memset_chk`, `__realpath_chk`, `__snprintf_chk`, `__strncpy_chk`, `__vsnprintf_chk`) originate in `librocksdb-sys`.
   - **Code generation & ISA**: `-fPIC` (`-fPIE` loses 379 FDEs; `-fno-PIC` loses 905), `-fomit-frame-pointer` (`-fno-omit-frame-pointer` loses 836 / 510 FDEs), `-ffunction-sections -fdata-sections` (omitting loses 79 FDEs, 0 gained), baseline `x86-64` (`-mpopcnt` loses 6 RocksDB FDEs incl. `0x5d3f1c0` + 1 jemalloc FDE `0x63ba680`, 0 gained; `-march=x86-64-v2` loses 53 FDEs; `-march=x86-64-v3` loses 484 FDEs; RocksDB `-msse4.2 -DHAVE_SSE42=1` loses 38 FDEs, 0 gained).
   - **C++ ABI (RocksDB & Snappy only)**: `-fexceptions` (`-fno-exceptions` loses 395 FDEs), `-frtti` (`-fno-rtti` loses 201 FDEs), `-DNDEBUG=1` (omitting loses 92 FDEs), `-std=c++17` for RocksDB (`-std=c++20` loses 376 FDEs). Dynamic `libstdc++.so.6` (`GLIBCXX_3.4.30`, `CXXABI_1.3.11`) is imported solely by `librocksdb-sys` (RocksDB and Snappy); all other statically linked native libraries (`zstd`, `lz4`, `zlib`, `bzip2`, `blst`, `secp256k1`, `blake3`, `sha3-asm`, `jemalloc`) have zero C++ ABI relocations.
   - **Dynamic OpenSSL**: `libssl.so.3` and `libcrypto.so.3` (`OPENSSL_3.0.0`) are dynamically linked via `DT_NEEDED` (57 dynamic imports in `.dynsym`; 0 static OpenSSL `.text` windows).
3. **`tikv-jemalloc-sys 0.6.1` feature configuration inferred from pairs + `.dynsym`**:
   - `stats` ON (`--disable-stats` loses 320 FDEs), `profiling` ON (omitting `--enable-prof` loses 61 FDEs, 0 gained), `initial-exec` TLS ON (`--disable-initial-exec-tls` loses 29 FDEs, 0 gained), `background_threads_runtime_support` ON and `background_threads` OFF (both `background_thread:false` and `background_thread:true` lose the 20,380-byte `0x6349be0` `malloc_conf_init_helper` FDE, 0 gained), `debug` OFF (`--enable-debug` loses 504 FDEs, 0 gained), and `--with-jemalloc-prefix=_rjem_` ON (`unprefixed_malloc_on_supported_platforms` OFF, proven by `.dynsym` retaining `UND malloc/free/calloc/realloc/posix_memalign@GLIBC_2.2.5`).
   - `disable_cache_oblivious` only toggles a `.data` boolean (`opt_cache_oblivious`), so `.text` FDEs alone do not distinguish it.

## Results (`pairs.json`)

Two completely independent build roots (`work/i11391-native-cc-1` and `work/i11391-native-cc-2`, 45 builds each = 90 builds) produced byte-identical results JSON (`SHA-256 240c34d4543e1e74e00089cb92660f97ef38c1a8d043fa451f7cc572a1a0e4ed`).

### Suite A: RocksDB 8.1.1 + Snappy + bzip2 1.0.8 + secp256k1-sys 0.10.0

Units: RocksDB (`env/io_posix.cc`, `env/fs_posix.cc`, `table/block_based/filter_policy.cc`, `util/status.cc`, `cache/sharded_cache.cc`, `db/log_reader.cc`), Snappy (`snappy/snappy.cc`), bzip2 (`blocksort.c`, `compress.c`, `decompress.c`, `bzlib.c`), secp256k1 (`depend/secp256k1/src/secp256k1.c`).

| Variant | Change from base | #115 FDEs matched (bytes) | Lost vs base | Gained vs base |
| --- | --- | ---: | ---: | ---: |
| `base` | Ubuntu 24.04 GCC 13.3.0 + cc-rs release defaults | 1,283 (428,783 B) | 0 | 0 |
| `O2` | -O2 instead of -O3 | 904 (98,018 B) | 398 | 19 |
| `O1` | -O1 instead of -O3 | 6 (188 B) | 1,278 | 1 |
| `Os` | -Os instead of -O3 | 34 (2,440 B) | 1,255 | 6 |
| `no-cet` | -fcf-protection=none (drops endbr64) | 329 (144,672 B) | 954 | 0 |
| `no-ssp` | -fno-stack-protector | 856 (139,746 B) | 428 | 1 |
| `ssp-basic` | -fstack-protector (basic instead of strong) | 1,009 (206,672 B) | 274 | 0 |
| `ssp-all` | -fstack-protector-all | 430 (242,365 B) | 873 | 20 |
| `fortify0` | -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 | 1,257 (393,953 B) | 27 | 1 |
| `fortify2` | -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 | 1,262 (401,800 B) | 22 | 1 |
| `fno-omit-fp` | -fno-omit-frame-pointer | 457 (23,969 B) | 836 | 10 |
| `fpie` | -fPIE instead of -fPIC | 915 (243,566 B) | 379 | 11 |
| `no-pic` | -fno-PIC instead of -fPIC | 389 (88,814 B) | 905 | 11 |
| `mpopcnt` | -mpopcnt | 1,277 (418,905 B) | 6 | 0 |
| `march-v2` | -march=x86-64-v2 | 1,230 (325,367 B) | 53 | 0 |
| `march-v3` | -march=x86-64-v3 | 800 (102,358 B) | 484 | 1 |
| `rocksdb-sse42` | RocksDB -msse4.2 -DHAVE_SSE42=1 | 1,245 (388,313 B) | 38 | 0 |
| `no-exceptions` | -fno-exceptions (C++ units) | 890 (258,257 B) | 395 | 2 |
| `no-rtti` | -fno-rtti (C++ units) | 1,083 (413,404 B) | 201 | 1 |
| `use-rtti` | RocksDB -DUSE_RTTI=1 feature | 1,283 (428,783 B) | 0 | 0 |
| `no-ndebug` | omit -DNDEBUG=1 (RocksDB/Snappy assertions on) | 1,204 (351,504 B) | 92 | 13 |
| `cxx20` | RocksDB -std=c++20 instead of -std=c++17 | 918 (268,157 B) | 376 | 11 |
| `snappy-cxx17` | Snappy -std=c++17 instead of -std=c++11 | 1,343 (452,186 B) | 0 | 60 |
| `no-func-sections` | omit -ffunction-sections -fdata-sections | 1,204 (327,782 B) | 79 | 0 |
| `rocksdb-no-comp` | RocksDB without SNAPPY/LZ4/ZSTD/ZLIB/BZIP2 defines | 1,278 (423,601 B) | 5 | 0 |
| `secp-no-recovery` | secp256k1 without ENABLE_MODULE_RECOVERY=1 | 1,269 (414,651 B) | 14 | 0 |
| `secp-lowmemory` | secp256k1 lowmemory feature (window=4, prec=2) | 1,278 (424,740 B) | 5 | 0 |
| `bzip2-with-stdio` | bzip2 without -DBZ_NO_STDIO | 1,277 (367,436 B) | 6 | 0 |

Notes on Suite A edge cases:
- `use-rtti` (`-DUSE_RTTI=1`): RocksDB's `util/cast_util.h` guards `dynamic_cast` under `ROCKSDB_USE_RTTI` inside `assert(...)`, which compiles out under `-DNDEBUG=1`, so `librocksdb-sys`'s `rtti` Cargo feature does not alter release `.text` code here (GCC's `-frtti` is already on by default and `-fno-rtti` loses 201 FDEs).
- `snappy-cxx17`: keeps all 16 Snappy FDEs (`lost = 0`) and gains 60 RocksDB C++17 `std::vector`/`std::string` COMDAT FDEs (e.g., `0x5d361e0` in `rocksdb/db/c.cc`) because compiling `snappy.cc` as C++17 emits the same libstdc++ C++17 COMDAT helpers already in RocksDB; it does not mean Snappy itself was compiled as C++17 (`librocksdb-sys/build.rs` explicitly sets `-std=c++11` for Snappy).
- `fortify2`/`fortify0` `gained = 1`: `0x61f0bc0` (240 B, `std::vector<std::string>` helper in `merge_operators.o`), a COMDAT coincidence outside the six compiled units, outweighed by 22 / 27 lost FDEs across the compiled units themselves.

### Suite B: `tikv-jemalloc-sys 0.6.1` (`jemalloc 5.3.0-1-ge13ca99...`)

Units: `jemalloc.pic.o`, `stats.pic.o`, `prof.pic.o`, `hpdata.pic.o`, `background_thread.pic.o`, `ctl.pic.o`.

| Variant | Change from base | #115 FDEs matched (bytes) | Lost vs base | Gained vs base |
| --- | --- | ---: | ---: | ---: |
| `base` | tikv-jemalloc-sys 0.6.1 [stats, profiling, bg-runtime, _rjem_, IE-TLS] | 543 (419,529 B) | 0 | 0 |
| `no-stats` | --disable-stats | 225 (87,899 B) | 320 | 2 |
| `no-prof` | omit --enable-prof | 482 (296,445 B) | 61 | 0 |
| `unprefixed` | omit --with-jemalloc-prefix=_rjem_ | 543 (419,529 B) | 0 | 0 |
| `disable-ie-tls` | --disable-initial-exec-tls | 514 (302,094 B) | 29 | 0 |
| `bg-false` | --with-malloc-conf=background_thread:false | 542 (399,149 B) | 1 | 0 |
| `bg-true` | --with-malloc-conf=background_thread:true | 542 (399,149 B) | 1 | 0 |
| `enable-debug` | --enable-debug | 39 (2,592 B) | 504 | 0 |
| `disable-cache-oblivious` | --disable-cache-oblivious | 543 (419,529 B) | 0 | 0 |
| `O2` | jemalloc -O2 instead of -O3 | 386 (191,434 B) | 159 | 2 |
| `no-cet` | jemalloc -fcf-protection=none | 54 (102,817 B) | 489 | 0 |
| `no-ssp` | jemalloc -fno-stack-protector | 137 (46,063 B) | 406 | 0 |
| `ssp-all` | jemalloc -fstack-protector-all | 132 (178,431 B) | 411 | 0 |
| `fortify0` | jemalloc -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 | 540 (380,994 B) | 3 | 0 |
| `fortify2` | jemalloc -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 | 541 (393,176 B) | 2 | 0 |
| `fno-omit-fp` | jemalloc -fno-omit-frame-pointer | 33 (10,774 B) | 510 | 0 |
| `mpopcnt` | jemalloc -mpopcnt | 542 (416,282 B) | 1 | 0 |

## Reproduce

100% offline from repository root on Linux x86-64 Ubuntu 24.04 (`GCC 13.3.0-6ubuntu2~24.04.1`, Python 3.12+ stdlib only; no crates.io downloads, no target execution):

```sh
p=research/work-items/RE-002-i11391-native-cc-flag-pairs
python3 -B "$p/run_pairs.py" --out work/i11391-native-cc-1 --json work/i11391-native-cc-1-results.json
python3 -B "$p/run_pairs.py" --out work/i11391-native-cc-2 --json work/i11391-native-cc-2-results.json
cmp work/i11391-native-cc-1-results.json work/i11391-native-cc-2-results.json
python3 -B "$p/verify.py" --rebuild-json work/i11391-native-cc-2-results.json
python3 -m unittest tests.test_i11391_native_cc_flag_pairs_115 -v
```

`verify.py` without `--rebuild-json` runs in < 3 seconds using only committed files and `artifacts/node/115/hl-node`, re-deriving all 7 witness FDEs, 7/7 single-byte corruption controls, the 9,094-FDE `endbr64` audit, dynamic import checks, and `MANIFEST.sha256`.

## Limitations

- Pair builds cover representative translation units of five vendored native libraries (RocksDB, Snappy, bzip2, secp256k1, jemalloc); the remaining statically linked C/asm libraries (`zstd-sys 2.0.13+zstd.1.5.6`, `lz4-sys 1.9.4`, `libz-sys 1.1.22` / zlib 1.3.1, `blst 0.3.17` `portable`, `blake3 1.8.5` `.S`, `sha3-asm 0.1.8/0.1.9`) are already raw-equal under the same Ubuntu 24.04 GCC 13.3.0 toolchain in their respective `RE-002-node115-*-source-link` packets.
- Flags that do not change emitted `.text` instructions (e.g., warning flags, `-g` when stripped, `disable_cache_oblivious` data-only default, or whether Ubuntu's defaults were implicit vs explicitly repeated in `CFLAGS`/`CXXFLAGS`) cannot be distinguished from `.text` FDEs alone.
