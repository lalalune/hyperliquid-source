# RE-001 #11363 · Complete `.tdata` section comparison and TLS inventory (node #115)

- **Issue:** Part of #11363 (parent #3929, delivery area 4 — sections outside `.text`).
- **Component:** `foundation` (1 first-party TLS symbol + 6 dependency TLS symbols across `rust-std`, `vendored-crates`, and `native-libraries`).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Claim status:** Observation for ELF headers, `.tdata`/`.tbss` bytes, and `.text` TLS operand displacements; compiled-source data equality for all 7 `.tdata` symbol initializers (2,834 symbol bytes + 14 alignment-padding zero bytes = 2,848/2,848 bytes of `.tdata`, covering all 34/34 nonzero qwords). No final-link section ordering claim and no captured-binary execution.

## Bounded question and result

Earlier packet [RE-001-i11363-w16-jemalloc-tls-initializer](../RE-001-i11363-w16-jemalloc-tls-initializer/README.md) matched `_rjem_je_tsd_tls` at `.tdata[216:2848]` (2,632 B, 27 of 34 nonzero qwords) without registering a data window, leaving `.tdata[0:216]` (7 nonzero qwords) and `.tbss` (1,632 B) open on #11363.

This packet identifies, rebuilds, verifies by independent `.text` `TPOFF32`/`GOTTPOFF->LE` operand displacement, and registers **all 7 `.tdata` symbols** in `research/data-windows/i11363-tdata-complete.json`:

| `.tdata` offset | ELF VA | `tpoff` (TP = `PT_TLS + 4480`) | Size | Nonzero qwords | Symbol / owner | `.text` witness |
| ---: | --- | ---: | ---: | ---: | --- | --- |
| `0..40` | `0x63f2ba0` | `-4480` | 40 B | 1 (`+16 = 8`) | `base::lock_id` `RefCell<Vec<[u64; 7]>>` thread_local (`foundation`, first-party; `lock_tls.rs`) | `0x29b126a` (`0x29b09f0`) |
| `40..41` | `0x63f2bc8` | `-4440` | 1 B | 0 | `std::sync::mpmc::waker::current_thread_id::DUMMY` (`rust-std`) | `0x160e591` (`0x160e510`) |
| `41..48` | `0x63f2bc9` | — | 7 B | 0 | Zero alignment padding before 8-byte-aligned `DTORS` (not registered as symbol) | — |
| `48..80` | `0x63f2bd0` | `-4432` | 32 B | 1 (`+64 = 8`) | `std::sys::thread_local::destructors::list::DTORS` (`rust-std`) | `0x5ca0d63` (`0x5ca0d20`) |
| `80..160` | `0x63f2bf0` | `-4400` | 80 B | 2 (`+88 = 2`, `+144 = 0x2000000000000`) | `tokio::runtime::context::CONTEXT` (`vendored-crates`, `tokio 1.53.1`) | `0x158f2e6` (`0x158f270`) |
| `160..208` | `0x63f2c40` | `-4320` | 48 B | 2 (`+168 = 2`, `+192 = 1`) | `tracing_core::dispatcher::CURRENT_STATE` (`vendored-crates`, `tracing-core 0.1.34`) | `0x5cffa41` (`0x5cffa10`) |
| `208..209` | `0x63f2c70` | `-4272` | 1 B | 1 (`+208 = 2`) | `rocksdb::perf_level` (`native-libraries`, `librocksdb-sys 0.11.0+8.1.1` `monitoring/perf_level.cc`, `kEnableCount = 2`) | `0x5d42f3e` (`0x5d42ea0`) |
| `209..216` | `0x63f2c71` | — | 7 B | 0 | Zero alignment padding before 8-byte-aligned `_rjem_je_tsd_tls` (not registered as symbol) | — |
| `216..2848` | `0x63f2c78` | `-4264` | 2,632 B | 27 | `_rjem_je_tsd_tls` (`native-libraries`, `tikv-jemalloc-sys`, `RE-001-i11363-w16-jemalloc-tls-initializer/tsd.o`) | `0x63ef871` (`0x63ef810`) |

- **Total `.tdata`:** 2,834 raw-equal compiled symbol bytes (0 relocations, 0 masks) + 14 verified zero alignment-padding bytes = **2,848 / 2,848 bytes (100.00%)** and **34 / 34 nonzero qwords**.
- **`.tbss` (1,632 bytes, `NOBITS`, `0x63f36c0`, `TP-1632..TP`):** `records.json` documents the 19 mapped thread-local slots referenced by `#115` `.text` across `arc-swap`, `abci`, `std` (the 7 slots from `RE-002-node115-elf-std-tls`), `hyper`, `log4rs`, `parking_lot_core`, `rand`, and `rocksdb` (`iostats_context`, `perf_context` + `__tls_init`, `ThreadStatusUtil`, `Random::GetTLSInstance`, `ThreadLocalPtr`). `.tbss` is `SHT_NOBITS` (zero file-backed bytes) and therefore has no file-backed data windows.

## Reproduce and verify

```sh
python3 research/work-items/RE-001-i11363-tdata-complete/verify.py
python3 -m pytest -q tests/test_i11363_tdata_complete_115.py
(cd research/work-items/RE-001-i11363-tdata-complete && sha256sum -c MANIFEST.sha256)
```

## Limits

- `base::lock_id` uses a layout-equivalent `RefCell<Vec<[u64; 7]>>` stand-in (`lock_tls.rs`, built twice deterministically with `rustc 1.95.0 -C opt-level=3 -C lto=thin -C overflow-checks=yes`) matching the observed 56-byte element stride and 8-byte alignment in `RE-001-node115-tls-lock-id`; the original private struct name is not recovered from `.tdata` alone.
- Alignment padding bytes (`.tdata[41:48]` and `.tdata[209:216]`, 14 zero bytes) are verified zero by `verify.py` and excluded from data-window credit.
- No acceptance gate is modified.
