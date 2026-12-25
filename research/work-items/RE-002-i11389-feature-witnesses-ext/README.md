# RE-002 node #115: byte witnesses for 23 additional cargo features across clap, rocksdb, tokio, blake3, const-hex, hyper and axum (#11389 item 4, partial)

- Component: `vendored-crates`. Issues: `#11389` item 4 (features against the build records), `#11387` (version and feature table).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Coordinate system: ELF virtual addresses (x86-64 PIE) mapped through `PT_LOAD` segments and `.rela.dyn` `R_X86_64_RELATIVE` addends.
- Static reading of the ELF only. Nothing is executed. No byte-coverage window is registered and no acceptance gate is changed.
- Extends [RE-002-i11389-feature-witnesses](../RE-002-i11389-feature-witnesses/README.md), which left `clap 2.34.0` `vec_map`/`wrap_help` and the remaining vendored directories undecided.

## Observations (reproduced by `probe.py --check`)

`probe.py` authenticates `artifacts/node/115/hl-node` against `a6e2897c…5301` and verifies 23 feature states (22 positive/instruction/Location witnesses and 1 clearly labeled absence-only inference) into [features.tsv](features.tsv):

| Crate | Feature | State | Binary witness in node #115 |
| --- | --- | --- | --- |
| `clap 2.34.0` | `vec_map` | `on` | `0x2e00b30` (`drop_in_place<vec_map::VecMap<clap::args::arg_builder::positional::PosBuilder>>`) frees a contiguous `0x1b0`-byte bucket array (`imul rsi, rax, 0x1b0`) and is directly called (`E8`) from `0x2e10c5c` and `0x2e10e02`. Under `not(feature = "vec_map")`, clap 2.34.0 aliases `VecMap` to `std::collections::BTreeMap`. |
| `clap 2.34.0` | `wrap_help` | `off` | `Help::_write_parser_help` (`0x16462d0`, `+0xb5..+0xda` at `0x1646385..0x16463aa`) clamps `term_width` directly against constant `0x78` (120) via `cmp rdx, 0x78 / mov ecx, 0x78 / cmovb rcx, rdx / mov esi, 0x78 / test rdx, rdx / cmove rcx, rsi / cmp byte ptr [rbx + 0x10], 0 / cmove rcx, rsi`. Zero `FF 15` calls to GOT `ioctl` (`0x64e89d8`) exist in clap `0x1636000..0x166b000`, and `"term_size"` occurs 0 times. |
| `clap 2.34.0` | `yaml` | `off (inference)` | Absence-only: `"yaml_rust"`, `"YamlLoader"`, and `"from_yaml"` each occur 0 times. |
| `rocksdb 0.21.0` | `snappy`, `zlib`, `bzip2`, `lz4` | `on` (4 features) | `rocksdb::CheckCompressionSupported` (`0x5d8dcc0`, `+0x40..+0x54` at `0x5d8dd00..0x5d8dd14`) switches on `CompressionType` bytes with `cmp al, 7 / je 0x5d8de20 / ja 0x5d8ded0 / cmp al, 6 / jne 0x5d8de38`: enums `0..5` (`No`, `Snappy=1`, `Zlib=2`, `BZip2=3`, `LZ4=4`, `LZ4HC=5`) all branch to the supported loop-continue path at `0x5d8de38`. Only enum `6` (`kXpressCompression`, Windows-only) falls through to `" is not linked with the binary."` at `0x965df8`. |
| `rocksdb 0.21.0` | `zstd` | `on` | `rocksdb::CheckCompressionSupported` branches `cmp al, 7 / je 0x5d8de20` (`call 0x620dd50` `ZSTD_versionNumber`, `cmp eax, 0x31f`) and `ja 0x5d8ded0` (`cmp al, 0x40` `kZSTDNotFinalCompression`). |
| `tokio 1.53.1` | `rt`, `rt-multi-thread`, `net`, `time`, `process`, `signal`, `io-util`, `sync` | `on` (8 features) | Verified directly from `.rela.dyn` `R_X86_64_RELATIVE` panic `Location` pointers resolving to `z_vendor/tokio/src/{runtime/scheduler/current_thread/mod.rs, runtime/builder.rs, runtime/scheduler/multi_thread/worker.rs, runtime/context/runtime_mt.rs, net/tcp/listener.rs, net/tcp/stream.rs, time/sleep.rs, runtime/time/wheel/mod.rs, process/unix/orphan.rs, signal/unix.rs, runtime/signal/mod.rs, io/util/write_all.rs, sync/batch_semaphore.rs, sync/broadcast.rs, sync/oneshot.rs}`. |
| `blake3 1.7.0` | `pure` | `off` | `.rela.dyn` `R_X86_64_RELATIVE` panic `Location` pointers resolve to `z_vendor/blake3/src/{ffi_sse2.rs, ffi_sse41.rs, ffi_avx2.rs, ffi_avx512.rs}`, which `blake3`'s `build.rs` disables when `feature = "pure"` is enabled. |
| `const-hex 1.14.0/1.14.1` | `force-generic` | `off` | `const_hex::arch::x86::decode_avx2` (`0x167ac00`) executes three AVX2 `vpbroadcastw ymm0..2` instructions; `cfg(feature = "force-generic")` compiles out the x86 SIMD module. |
| `hyper 0.14.x` | `http1`, `http2`, `server` | `on` (3 features) | `.rela.dyn` panic `Location` pointers resolve to `z_vendor/hyper/src/{proto/h1/conn.rs, proto/h1/encode.rs, proto/h2/mod.rs, proto/h2/server.rs, server/conn.rs, server/tcp.rs}`. |
| `axum 0.6.20` | `json`, `tokio` | `on` (2 features) | `.rela.dyn` panic `Location` pointers resolve to `z_vendor/axum/src/json.rs` and `z_vendor/axum/src/extract/connect_info.rs`. |

## Inferences and unknowns

- **Inference:** `clap 2.34.0` `yaml` is recorded as `off (inference)` because absence of strings does not prove a feature was off if the feature code was dead-code eliminated.
- **Unknowns / not decided here:**
  - `clap 2.34.0` `debug` / `unstable` / `doc`, `tokio` `fs` / `macros` / `test-util`, `blake3` `rayon` / `mmap` / `zeroize` (absence of `blake3` rayon symbols does not distinguish `rayon` off from unused `update_rayon`), `rocksdb` `multi-threaded-cf` / `jemalloc`, `hyper` `client` vs private `hyper` fork (`#11388`), and `rust_decimal` `maths`.
  - Feature states for the remaining crates in `RE-002-i11387-crate-version-table/table.json` that still have `closure: "unrecovered"`.

## Negative controls

`probe.py --check --controls` mutates one byte at each instruction witness (`0x2e00b48` `VecMap` stride, `0x164638c` `0x78` width clamp, `0x5d8dd13` `cmp al, 6` compression switch, `0x167ac11` AVX2 `vpbroadcastw`) and asserts every check rejects the mutated image.

## Reproduce

```sh
python3 -B research/work-items/RE-002-i11389-feature-witnesses-ext/probe.py --check --controls
python3 -B -m unittest tests/test_i11389_feature_witnesses_ext_115.py
(cd research/work-items/RE-002-i11389-feature-witnesses-ext && sha256sum -c MANIFEST.sha256)
```

Commands and outputs are recorded in [offline.log](offline.log). MIT licensed.
