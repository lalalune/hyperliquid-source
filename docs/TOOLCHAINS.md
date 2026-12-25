# Toolchain evidence and development setup

| Artifact | Rust stamp | LLVM linker stamp | Clang stamp | Unwind entries |
| --- | --- | --- | --- | ---: |
| Node #115 | 1.95.0, 59807616e, 2026-04-14 | LLD 22.1.2 | 22.1.0-rc2 | 135313 |

Source: preserved binary inventories; `make reproduce` regenerates them.
Unwind entry counts are a proxy for function counts, not a complete function census.

The root rust-toolchain.toml selects Rust 1.95.0 for node #115 development.
Some retained #115 proof runners explicitly use research Rust 1.94.1 to reproduce
their existing independently compiled experiments. Setup installs both. Those
research builds do not establish the original compiler flags or whole-node identity.

The .devcontainer uses Linux/amd64 on Ubuntu 24.04 and installs both Rust
versions, Python, GPG, ripgrep and distribution LLVM/binutils. Its distribution
LLVM is for inspection, not asserted to match either target linker. On Apple
Silicon the container needs amd64 emulation. Host-native macOS rustc is useful
for development but cannot establish Linux binary equivalence.

Exact LLD/clang versions above are recorded requirements for a later matched
build image. Merely matching the Rust release is insufficient for byte identity.

The [node #115 build plan](../research/work-items/RE-002-node115-build-plan/build-plan.json)
is the record of build settings. Settings inferred from pair builds, where only
one flag changes and only one value reproduces #115 bytes:

| Setting | Value | Evidence |
| --- | --- | --- |
| `opt-level` | 3 | [zmij opt/overflow matrix](../research/work-items/RE-001-i11391-r6w12-opt-overflow-matrix/README.md) |
| `overflow-checks` | on | same matrix |
| `lto` | thin | [LTO mode pair](../research/work-items/RE-002-i11391-lto-mode-pair/README.md) |
| `debug-assertions` | off | [profile flag pairs](../research/work-items/RE-002-i11391-profile-flag-pairs/README.md) |
| `panic` | `unwind` | same pairs |
| `force-frame-pointers` | no | [frame-pointer control](../research/work-items/RE-002-node115-frame-pointer-control/README.md) |
| `target-cpu` / features | x86-64 baseline; SIMD only in runtime-dispatched kernels | [CPU-feature census](../research/work-items/RE-002-i11391-cpu-feature-census/README.md) |
| `strip` | `symbols`, by the linker (not GNU strip, llvm-strip or rust-objcopy afterwards) | [link layout test](../research/work-items/RE-002-i11391-link-layout/README.md) |
| `codegen-units` | unset (rustc default 16 with small-unit joining; explicit 16 loses 116 #115 functions) | [unset codegen-units](../research/work-items/RE-002-i11391-unset-codegen-units/README.md), [second set](../research/work-items/RE-002-i11391-unset-second-set/README.md) |
| `debug` | not `2` (`0`, `line-tables-only`, and `1` indistinguishable in stripped binary) | [dependency unit order](../research/work-items/RE-002-i11391-dependency-unit-order/README.md) |
| `code-model` | `small` (`medium` loses 178/229 records and emits 2,134 non-small-reloc funcs) | [extended codegen pairs](../research/work-items/RE-002-i11391-extended-codegen-pairs/README.md) |
| `symbol-mangling-version` | legacy (`v0` misplaces 114 of 395 functions, legacy 1) | [compiler flag pairs](../research/work-items/RE-002-i11391-rustflags-pairs/README.md) |
| loop / SLP vectorization | enabled (rustc defaults; disabling SLP loses 37/229 records, 504 FDEs) | same packet |
| `rust-lld --icf` | `none` (default); `--icf=all` and `-addrsig`+`--icf=safe` excluded; `--icf=safe` alone is byte-identical | [ICF vtables](../research/work-items/RE-002-node115-i11391-b/README.md), [ICF-safe & alignment](../research/work-items/RE-002-i11391-icf-safe-and-align-provenance/README.md) |

Each covers the crates its test compiled; per-package overrides stay possible.
`codegen-units` is not 1 for the crates the requests harness models, but 4 to 256 are not distinguished ([codegen-units sweep](../research/work-items/RE-002-i11391-codegen-units-sweep/README.md)). Duplicate panic-Location records give lower bounds of 11, 9, 10 and 8 units for the crates holding the l1, base, node and node-bin windows of #115, and no window needs more than 16 ([Location copy census](../research/work-items/RE-002-i11391-location-copy-census/README.md)). Function order gives the count itself: `base` holds 16 code objects, and `l1`, `node` and `node-bin` 16 or 17 at the strictest setting, so `codegen-units = 16` is inferred for these crates ([object order census](../research/work-items/RE-002-i11391-object-order/README.md)). The functions of tokio and chrono stand in #115 in the order of a 16-unit build and of no other tested count, which excludes another value for all dependencies. The setting was left out, not written as 16: an explicit 16 misplaces functions of http, rust_decimal, rayon-core, serde_json and parking_lot, while builds without it give the #115 order in every crate, because rustc then joins small units ([unset codegen-units](../research/work-items/RE-002-i11391-unset-codegen-units/README.md)). It also changes code: with 16, h2 inlines tracing's `__is_enabled`, which #115 calls, and a harness loses 116 functions of #115 ([second set](../research/work-items/RE-002-i11391-unset-second-set/README.md)). A build that has to reproduce #115 must not set `codegen-units` for all crates. A small harness crate may need a count of its own, because the #115 crate that it stands for is large ([harness sweep](../research/work-items/RE-002-i11391-harness-unset-sweep/README.md)). The same order excludes `debug = 2` for tokio and chrono, while no debug info, line tables and `debug = 1` are not distinguished ([dependency unit order](../research/work-items/RE-002-i11391-dependency-unit-order/README.md)). The tokio `raw::dealloc` forms of #115 follow the spawning crate's profile and content, not a tokio override, and do not identify a unit count. A global `-C llvm-args=-inline-threshold=180` is disfavoured: the requests probe reproduces 15 of 250 records instead of 229 ([package override pairs](../research/work-items/RE-002-i11391-package-override-pairs/README.md)). The LLVM inliner and ThinLTO-import options are inferred to be the defaults. Each of `-inline-threshold`, `-import-instr-limit`, `-inline-cold-callsite-threshold`, `-inlinehint-threshold` and `-inlinecold-threshold` was set to the values harness packets use, globally, for the final crate only, or for the instantiating crate only through a rustc wrapper, and each reproduces fewer records than the default. Even an explicit `-inline-threshold=250`, the O3 value, does this ([LLVM knob pairs](../research/work-items/RE-002-i11391-llvm-knob-pairs/README.md)). The same holds globally for `-inline-instr-cost=7`, `-simplifycfg-sink-common=false` and `-force-import-all`. `-rotation-max-header-size=4` keeps the records but loses 638 whole-image FDEs. Harness thresholds are therefore context compensation, not #115 flags. Other RUSTFLAGS and the dependency lock remain unresolved.
The default rustc 1.95.0 link through rust-lld reproduces the #115 program headers, RELRO, dynamic flags, GNU-only hash style and 20-byte build-id without extra link arguments. The `.gcc_except_table`-before-`.rodata` order follows from the first Rust object in link order, not from a linker option ([link input order](../research/work-items/RE-002-i11391-link-input-order/README.md)). Startup `.init_array`/`.fini_array` dynamic relocations follow native unit order and std priority ([startup registrations](../research/work-items/RE-002-node115-i11391-a/README.md)). The integrated release `src/hl-node` build (`lto = "thin"`, `strip = "symbols"`) reproduces 19/22 `link_compare` properties, 12/12 TLS-aware segments, 7/7 `DT_NEEDED`, `.gcc_except_table`-before-`.rodata`, byte-identical `.shstrtab`, and all 4 `.comment` stamps with zero custom linker flags ([hl-node link layout](../research/work-items/RE-002-i11391-hl-node-link-layout/README.md)); the remaining section-alignment differences (`.text` 256, `.rodata` 128, `.bss` 64) are input-section alignments (`sha3-asm` `.align 256`, `#[repr(align(128))]`, jemalloc `CACHELINE=64`; [ICF-safe & alignment](../research/work-items/RE-002-i11391-icf-safe-and-align-provenance/README.md)). `symbol-mangling-version` (`legacy` vs `v0`) is indistinguishable in stripped `#115` ([extended codegen pairs](../research/work-items/RE-002-i11391-extended-codegen-pairs/README.md)).
The clang stamp comes from Rust's precompiled compiler-builtins `popcountdi2.o` ([stamp origin](../research/work-items/RE-001-i11391-r6w11-clang-stamp-origin/README.md)),
not from a node C/C++ build; those objects carry the GCC 13.3.0 stamp.

The official Rust 1.95.0 x86-64 Linux compiler package contains a candidate
linker whose configured default reproduces all text in the node's LLD stamp.
The same Rust release's Apple Silicon linker includes a different repository
string when linking Linux ELF. See the [distribution hashes and controlled fixture links](../research/work-items/RE-002-node115-linker-stamp/README.md).

### Native C/C++/asm libraries and C/C++ build flags

All **12,353** `native-libraries` windows (**7,132,888 / 7,132,888 bytes**, including all **9,094** `endbr64` FDEs in the image and zero uncompared FDEs across `0x5d0ed60..0x63f0a00`) are raw-equal to Ubuntu 24.04 `GCC 13.3.0-6ubuntu2~24.04.1` source builds (`RE-002-node115-native-text-link` matches all 7,220,800 consecutive bytes of `[0x5d0ed60, 0x63f1ba0)`).

Controlled one-setting-at-a-time pair builds across five vendored native libraries ([native C/C++ flag pairs](../research/work-items/RE-002-i11391-native-cc-flag-pairs/README.md)) infer the C/C++ object flag set as `cc-rs` release defaults under Ubuntu 24.04 GCC 13.3.0: `-O3`, `-ffunction-sections -fdata-sections`, `-fPIC`, `-m64`, `-fomit-frame-pointer`, baseline `x86-64` (no `-mpopcnt`, `-march=x86-64-v2/v3`, or RocksDB `-msse4.2 -DHAVE_SSE42=1`), Ubuntu default hardening `-fcf-protection=full`, `-fstack-protector-strong`, and `-D_FORTIFY_SOURCE=3` (distinguished from `=2` and `=0` in both RocksDB and jemalloc), and C++ `-fexceptions`, `-frtti`, `-DNDEBUG=1`, `-std=c++17` (RocksDB) / `-std=c++11` (Snappy).

| Native library | Reproducing source / version & features | Linkage & notes |
| --- | --- | --- |
| RocksDB + Snappy | `librocksdb-sys 0.11.0+8.1.1` (`rocksdb 0.21.0`: `snappy`, `lz4`, `zstd`, `zlib`, `bzip2`) | Static C++ (`-std=c++17` / Snappy `-std=c++11`); sole C++ caller of dynamic `libstdc++.so.6` (`GLIBCXX_3.4.30`, `CXXABI_1.3.11`) and all 7 fortified `__*_chk` imports |
| jemalloc | `tikv-jemalloc-sys 0.6.1` (or `0.6.0`, identical code; `5.3.0-1-ge13ca99...`; `stats`, `profiling`, default `background_threads_runtime_support`, `background_threads` off, initial-exec TLS on, `_rjem_` prefix) | Static C (`_rjem_` prefix confirmed by glibc `malloc`/`free`/`calloc`/`realloc`/`posix_memalign` dynamic imports) |
| Zstandard | `zstd-sys 2.0.13+zstd.1.5.6` (`legacy`, `zdict_builder`) | Static C + asm (`huf_decompress_amd64.S`, runtime BMI2 variants) |
| LZ4 | `lz4-sys 1.9.4` | Static C |
| zlib | `libz-sys 1.1.22` (`zlib 1.3.1`, header literal `1.3.1` at `0x433f30`) | Static C |
| bzip2 | `bzip2-sys 0.1.13+1.0.8` (`-DBZ_NO_STDIO`) | Static C |
| secp256k1 | `secp256k1-sys 0.10.0` + `0.11.0` (`recovery`, default window 15) | Static C (both semver-incompatible versions linked) |
| BLST | `blst 0.3.17` (`portable`) | Static C + asm (runtime ADX/SHA-NI dispatch) |
| BLAKE3 | `blake3 1.8.5` | Static x86-64 `.S` SIMD assembly (SSE2, SSE4.1, AVX2, AVX-512) |
| Keccak / SHA3 | `sha3-asm` / `keccak-asm` `0.1.8` or `0.1.9` (byte-identical generated asm; indistinguishable from native bytes, `RE-002-node115-keccak-version-compare`) | Static asm |
| OpenSSL | `libssl.so.3` + `libcrypto.so.3` (`OPENSSL_3.0.0`, 57 dynamic imports) | Dynamic (`DT_NEEDED`); zero static OpenSSL code in `.text` |
| CRT & runtime | Ubuntu 24.04 glibc 2.39 (`Scrt1.o`, `atexit.oS`, `pthread_atfork.oS`) + GCC 13.3.0 (`crtbeginS.o`) + `libstdc++.so.6`, `libgcc_s.so.1`, `libc.so.6`, `libm.so.6` | CRT static + system runtime dynamic (`DT_NEEDED`); `popcountdi2.o` from Rust 1.95.0 `compiler-builtins` |

### Replaying the ThinLTO Debug formatter comparisons

The storage/ABCI, consensus/staking and Stream E2 Debug packet verifiers build
their Rust reference programs with Rust 1.95.0 for `x86_64-unknown-linux-gnu`.
They read saved post-ThinLTO code-generation objects from a **successful whole
program link**. An object-only build produces different machine code. Neither
the reference executable nor the captured node runs during these comparisons.

On Linux x86-64 the default system linker is sufficient. On another host,
install the Linux target with `rustup target add --toolchain 1.95.0
x86_64-unknown-linux-gnu` and set
`CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER` to a working Linux x86-64 GNU
linker driver with a compatible sysroot. A wrapper that runs
`zig cc -target x86_64-linux-gnu "$@"` was tested with Zig 0.14.1 on arm64
macOS. After `make fde-index`, each existing packet supports
`python3 verify.py --self-test` from its own directory.
