# RE-002-i3929-rr03-public-deps-and-syslibs-audit

Binary-grounded **RR-03** (Public dependencies, system libraries, C/C++ native link closure, and license audit — issue #11387 / #3929) for Linux x86-64 **hl-node #115** (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Honest Status

- **RR-03 status:** `open` (honest bounded closure — `7/7` shared libraries match `#115`, `53/53` `VERNEED` tags are verified on Ubuntu 24.04, and all `11/11` statically linked C/C++/asm native libraries are audited, while `65/131` `z_vendor` Rust crates remain unvendored in `src/`).
- **Target binary:** `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Offline lockfile closure:** `src/hl-node/Cargo.lock` locks `443` packages with `0` external sources; `404/404` top-level `src/*/Cargo.lock` files have `0` external `crates.io`/`git+` sources.
- **`z_vendor` 131-crate partition:** `41/131` in `src/hl-node/Cargo.lock` · `25/131` vendored in `src/*/vendor/` outside `hl-node` · `65/131` open (not yet vendored in `src/`). All `131/131` crates are exhaustively version-scored across 7,269 crates.io releases in [RE-002-i11387-crate-version-table](../RE-002-i11387-crate-version-table/README.md).
- **System libraries (`DT_NEEDED`, `VERNEED`, and `.dynsym` closure):** `7/7` `#115` `DT_NEEDED` libraries, `53/53` `VERNEED` tags, and all `508` imported `UND` dynamic symbols (`498` versioned + `10` unversioned) are verified against `#115` and Ubuntu 24.04 (`RR-07` runtime base). Rebuilt offline Linux x86-64 `src/hl-node` now links **7/7 target `DT_NEEDED` libraries** (`0` missing) with `50` `VERNEED` tags strictly a subset of `#115`'s `53` tags (`libstdc++.so.6` 20/20 tags & 165/165 symbols, `libgcc_s.so.1` 3/3 & 14/14, `libm.so.6` 2/2 & 5/5, `ld-linux-x86-64.so.2` 1/1 & 1/1, `libssl.so.3` `OPENSSL_3.0.0`, `libcrypto.so.3` `OPENSSL_3.0.0`, `libc.so.6` 22/25 `GLIBC_2.2.5..2.39`).

## Target #115 Dynamic Link Closure (`DT_NEEDED`, `VERNEED`, `.dynsym`, Ubuntu 24.04)

| Shared Library (`DT_NEEDED`) | `#115` `VERNEED` | `#115` `UND` Syms | Rebuilt `hl-node` (`VERNEED` / Syms) | Ubuntu 24.04 Package & Observed Version | System License | `src/hl-node` Provider |
| --- | ---: | ---: | ---: | --- | --- | --- |
| `libstdc++.so.6` | `20` | `165` | `20` / `165` | `libstdc++6:amd64` `14.2.0-4ubuntu2~24.04.1` | `GPL-3.0-or-later WITH GCC-exception-3.1` | `librocksdb-sys 0.11.0+8.1.1` |
| `libssl.so.3` | `1` (`OPENSSL_3.0.0`) | `30` | `1` / `13` | `libssl3t64:amd64` `3.0.13-0ubuntu3.11` | `Apache-2.0` | `openssl-sys 0.9.109` (`native-tls 0.2.12`) |
| `libcrypto.so.3` | `1` (`OPENSSL_3.0.0`) | `28` | `1` / `14` | `libssl3t64:amd64` `3.0.13-0ubuntu3.11` | `Apache-2.0` | `openssl-sys 0.9.109` (`native-tls 0.2.12`) |
| `libgcc_s.so.1` | `3` (`GCC_3.0..4.2.0`) | `14` | `3` / `14` | `libgcc-s1:amd64` `14.2.0-4ubuntu2~24.04.1` | `GPL-3.0-or-later WITH GCC-exception-3.1` | `rustc 1.95.0` std unwind |
| `libm.so.6` | `2` (`GLIBC_2.2.5/2.29`) | `5` | `2` / `5` | `libc6:amd64` `2.39-0ubuntu8.8` | `LGPL-2.1-or-later` | `librocksdb-sys` + std math |
| `libc.so.6` | `25` (`GLIBC_2.2.5..2.39`) | `255` | `22` / `221` | `libc6:amd64` `2.39-0ubuntu8.8` | `LGPL-2.1-or-later` | `rustc 1.95.0` std + `libc 0.2.191` |
| `ld-linux-x86-64.so.2` | `1` (`GLIBC_2.3`) | `1` | `1` / `1` | `libc6:amd64` `2.39-0ubuntu8.8` | `LGPL-2.1-or-later` | ELF64 `PT_INTERP` + `__tls_get_addr` |
| **Total (7/7)** | **53 / 53 Ubuntu 24.04 OK** | **498 (+10 unversioned = 508)** | **50 / 433 (+10 unversioned)** | All 7 present on `ubuntu:24.04` runtime | All standard OS runtime terms | **7 / 7 linked (`0` missing)** |

Unversioned `UND` symbols in `#115` (10): `ZSTD_trace_{compress,decompress}_{begin,end}`, `_ITM_{register,deregister}TMCloneTable`, `_ZTHN7rocksdb10perf_levelE`, `_ZTHN7rocksdb15ConcurrentArena9tls_cpuidE`, `__gmon_start__`, `posix_spawn_file_actions_addchdir`. Rebuilt `hl-node` carries all 10 of these 10.

## Statically Linked C/C++/asm Native Libraries in `#115` (11/11 Audited)

| Native Crate | Upstream Library | `#115` Version & Features | `hl-node` Lock | Crate / Upstream C License | Primary Evidence |
| --- | --- | --- | --- | --- | --- |
| `librocksdb-sys` | RocksDB 8.1.1 + bundled Snappy | `0.11.0+8.1.1` (`snappy,lz4,zstd,zlib,bzip2`) | `0.11.0+8.1.1` | `MIT/Apache-2.0/BSD-3-Clause` / `Apache-2.0 OR GPL-2.0-only` | `RE-002-node115-native-libs-wave{2,3}-*` |
| `tikv-jemalloc-sys` | jemalloc 5.3.0-1-ge13ca99... | `0.6.1` (`stats,profiling`) | vendored in `src/` | `MIT OR Apache-2.0` / `BSD-2-Clause` | `RE-002-node115-native-libs-wave{2,3}-*` |
| `zstd-sys` | Zstandard 1.5.6 | `2.0.13+zstd.1.5.6` (`legacy,zdict_builder`) | `2.2.0+zstd.1.6.0` | `MIT/Apache-2.0` / `BSD-3-Clause OR GPL-2.0-only` | `RE-002-node115-native-libs-wave2-census` |
| `lz4-sys` | LZ4 1.9.4 | `1.9.4` | `1.11.1+lz4-1.10.0` | `MIT` / `BSD-2-Clause` | `RE-002-node115-native-libs-wave2-census` |
| `libz-sys` | zlib 1.3.1 | `1.1.22..1.1.31` (`static`) | `1.1.33` | `MIT OR Apache-2.0` / `Zlib` | `RE-002-node115-vendor-census` |
| `bzip2-sys` | bzip2 1.0.8 | `0.1.8+1.0.8..0.1.12+1.0.8` (`static`) | `0.1.12+1.0.8` | `MIT OR Apache-2.0` / `bzip2-1.0.6` | `RE-002-node115-bzip2-block-decoder-link` |
| `secp256k1-sys` | libsecp256k1 | `0.10.0` and `0.11.0` (`recovery`) | `0.10.0` | `CC0-1.0` / `MIT` | `RE-002-node115-native-libs-wave2-census` |
| `blst` | blst 0.3.17 | `0.3.17` (`portable`) | open | `Apache-2.0` / `Apache-2.0` | `RE-002-node115-native-libs-wave2-census` |
| `blake3` | BLAKE3 SIMD `.S` asm | `1.7.0` (locations) / `1.8.5` (`.S` kernels) | open | `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | `RE-002-node115-native-libs-wave2-census` |
| `keccak-asm` | sha3-asm Keccak-f[1600] | `0.1.5..0.1.8` (`sha3-asm 0.1.8/0.1.9`) | open | `MIT` / `MIT` | `RE-002-node115-keccak-version-compare` |
| `compiler-builtins` | Rust 1.95.0 sysroot (`clang 22.1.0-rc2`) | `rustc 1.95.0` (`59807616e`) | linked via sysroot | `MIT OR Apache-2.0` | `RE-001-i11391-r6w11-clang-stamp-origin` |

## License Closure (`RR-05`)

- **Bundled C/C++/asm sources:** `0` GPL-only compiled files across all vendored `-sys` crates ([RE-002-i3929-native-source-licenses](../RE-002-i3929-native-source-licenses/README.md); includes `openssl-sys-0.9.109/build/expando.c` audited as `not compiled`, covered by `LICENSE-MIT`).
- **Source & vendored crate SBOM:** `0` external `Cargo.lock` sources across all first-party locks, `100%` permissive SPDX + bundled license files across all vendored crates ([RE-002-i3929-release-source-license-bom](../RE-002-i3929-release-source-license-bom/README.md)).
- **Private `z_forks` upstream bases:** `8/8` permissive (`MIT` / `MIT OR Apache-2.0`, [RE-002-i3929-zforks-closure-and-license-audit](../RE-002-i3929-zforks-closure-and-license-audit/README.md)).
- **Runtime container notices:** `src/hl-node/collect-notices.sh` verifies and collects all `64/64` linked vendored crate notices (including all 9 TLS/OpenSSL crates, RocksDB + compression, and `secp256k1-sys`), repo `LICENSE`, and Rust 1.95.0 stdlib + `addr2line-0.25.1` notices.

## Matched Dependency `.text` Coverage (Live Registry Snapshot)

| Dependency Category | Windows | Bytes |
| --- | ---: | ---: |
| `vendored-crates` | `62,041` | `29,997,288` |
| `first-party` | `25,740` | `24,565,188` |
| `rust-core` | `21,243` | `7,915,444` |
| `rust-alloc` | `11,041` | `7,417,630` |
| `native-libraries` | `12,349` | `7,134,788` |
| `rust-std` | `1,256` | `531,617` |
| `compiler-builtins` | `18` | `3,003` |
| `socket2` | `2` | `454` |

## Verification & Controls

```bash
python3 research/work-items/RE-002-i3929-rr03-public-deps-and-syslibs-audit/audit.py --self-test
python3 -m unittest tests.test_i3929_rr03_public_deps_and_syslibs_115
```

`audit.py --self-test` verifies 10 fail-closed negative controls: premature `rr03_status=approved`, wrong `#115` SHA-256, dropped `z_vendor` crate, external `Cargo.lock` source, missing `DT_NEEDED` library, tampered `VERNEED` tag, missing `hl-node` `DT_NEEDED` parity (`<7`), tampered `UND` dynamic symbol total, dropped static native library, and non-permissive native C/C++ license.

`audit.py` reads ELF64 little-endian `DT_NEEDED`, GNU `VERNEED` (`.gnu.version_r`), GNU `VERDEF` (`.gnu.version_d`), and `.dynsym`+`.gnu.version` dynamic symbol closures using a strict stdlib-only pure-Python parser (plus `PT_DYNAMIC`+`PT_LOAD` fallback for section-stripped ELF64 binaries), so verification and unit tests run identically on macOS and minimal hosts where GNU `readelf` is absent. When `readelf` is present on `PATH`, `audit.py` cross-checks the pure-Python result against `readelf -d -V`.
