# RE-002-i3929-http-h2-hyper-tls-census

- **Issue**: `#3929` (Node #115 acceptance audit: unmatched pure-vendor `.text` FDE coverage)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc +1.95.0 (59807616e 2026-04-14)` (`--release --offline --locked --target x86_64-unknown-linux-gnu`, `lto = "thin"`, `RUSTFLAGS="-C save-temps"`)
- **Attribution**: Strictly `dependency = "vendored-crates"`, `component = "foundation"` (`0` first-party credit, `0` `drop_in_place` glue, `0` `core`/`alloc`/`std` sysroot credit, `0` gate flips).

## Summary

Independent `#![forbid(unsafe_code)]` Rust harness exercising unmodified permissively licensed crates.io sources (`tokio 1.53.1`, `hyper 0.14.29`, `http 0.2.12`, `h2 0.3.26`, `hyper-tls 0.5.0`, `tokio-native-tls 0.3.1`, `native-tls 0.2.14`, `bytes 1.11.1`, `slab 0.4.12`, `jsonrpsee-types 0.26.1`) with x86-64 psABI TLS relaxations (`R_X86_64_TLSGD`, `R_X86_64_GOTTPOFF`, `R_X86_64_TPOFF32`) verified byte-for-byte via `tools/byte_progress.py:relaxation_bytes()`.

- **New unmatched pure-vendor FDEs**: `105` complete `.eh_frame` `.text` FDEs (`node115-i3929-h2-*`)
- **Total bytes**: `34,885 B` (`29,614 B` raw-equal, `0` raw-equal FDEs, `8` TLS-relaxed FDEs, `55` Location-proven FDEs, `0` rejected first-party Location xrefs, `0` overlaps)
- **Per-crate breakdown**:
  - `tokio 1.53.1`: `54` FDEs (`22,602 B`) — `Harness::{poll, shutdown, drop_join_handle_slow}`, `raw::dealloc`, `AsyncWrite::poll_write_vectored`, `CachedParkThread::block_on`
  - `http 0.2.12`: `7` FDEs (`6,517 B`) — `HeaderMap::try_reserve_one`
  - `hyper 0.14.29`: `23` FDEs (`2,741 B`) — `Error::with`, `NotEof::fmt`, `date::extend`, `Server::bind`
  - `slab 0.4.12`: `4` FDEs (`1,124 B`) — `Slab::insert_at`
  - `jsonrpsee-types 0.26.1`: `2` FDEs (`838 B`) — `params::invalid_params`
  - `native-tls 0.2.14`: `6` FDEs (`402 B`) — `Error::source`
  - `hyper-tls 0.5.0`: `3` FDEs (`357 B`) — `MaybeHttpsStream::AsyncWrite`
  - `h2 0.3.26`: `4` FDEs (`204 B`) — `Peer::fmt`
  - `bytes 1.11.1`: `2` FDEs (`100 B`) — `Chain::remaining`

## Reproduction & Verification

```bash
CARGO_TARGET_DIR=work/i3929/target-h2 RUSTFLAGS="-C save-temps" \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-002-i3929-http-h2-hyper-tls-census/harness/Cargo.toml

PYTHONDONTWRITEBYTECODE=1 python3 \
  research/work-items/RE-002-i3929-http-h2-hyper-tls-census/census.py --verify

(cd research/work-items/RE-002-i3929-http-h2-hyper-tls-census && sha256sum -c MANIFEST.sha256)

PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v \
  tests/test_audit_i3929_http_h2_hyper_tls_census_115.py
```
