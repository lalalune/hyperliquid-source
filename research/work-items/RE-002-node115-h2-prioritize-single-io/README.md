# RE-002-node115-h2-prioritize-single-io

- **Issue**: #11389 (vendored-crates; functions from part p13, taken over by vendored-crates-p03)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo build --release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `CARGO_INCREMENTAL=0`, `RUSTFLAGS="-C save-temps"`, `tikv-jemallocator 0.6.0`
- **Harness**: `harness/` is the hyper 0.14.16 + hyper-tls 0.5.0 harness of
  [RE-002-i3929-hyper-fork-tls-tracing-log-census](../RE-002-i3929-hyper-fork-tls-tracing-log-census/README.md)
  (h2 0.3.26, tracing 0.1.41 `[log]`, log 0.4.35 `max_level_off`, tokio 1.53.1) with one change: `main` drives
  only the HTTPS client functions (`client_get_tls`, `client_req_tls`), not the plain-HTTP client or the server.
- **Attribution**: `dependency = "vendored-crates"`, `component = "foundation"`, crate `h2 0.3.26` (MIT). No first-party credit, no gate change.
- **Claim status**: observation (static parsing and a local rebuild; the captured binary is never executed).

## Result

3 complete `.text` FDEs that had no window, 15,762 B, all relocation-qualified (14,442 B raw-equal outside
relocation fields; no whole-FDE raw-equal window), each Location-proven against `z_vendor/h2`:

| Target FDE | Bytes | Rebuilt symbol |
| --- | ---: | --- |
| `0x1762510` | 10,690 | `h2::proto::streams::prioritize::Prioritize::poll_complete` (with `pop_frame` inlined) |
| `0x1760d70` | 2,536 | `h2::codec::framed_write::FramedWrite<T,B>::flush` |
| `0x2a71df0` | 2,536 | `h2::codec::framed_write::FramedWrite<T,B>::flush` (same rebuilt body as `0x1760d70`) |

`0x2a71df0` and `0x1760d70` are matched by one compiled body: their bytes outside relocation fields are equal and
their relocations resolve to different callee copies in #115.

## Build-context finding (observation, then inference)

- Observation: in the upstream harness (plain client, HTTPS client and server all driven) `pop_frame` stays out of
  line (9,317 B) and each `Prioritize::poll_complete` is about 1,510 B. #115 has no out-of-line `pop_frame`: its
  four `poll_complete` copies (`0x1523050` and `0x1762510` 10,690 B, `0x2a73f60` 11,148 B, `0x2a76af0`
  11,153 B) all contain it.
- Observation: driving one IO type only (this harness) gives a 10,690 B `poll_complete` that is relocation-qualified
  against `0x1762510`, and a 2,685 B `reclaim_frame` equal to the already registered `0x1525a20` and `0x1764ee0`
  (`node115-i3929-p01hfn-*`, not credited here).
- Inference: `pop_frame` is generic over `B` only, so it is inlined when a single `poll_complete<T>` uses it. In the
  node each `SendBuf<B>` type reaches `poll_complete` through one IO type.
- Observation: the probe `cmp dword ptr [r9 + X], 4` near the start of `poll_complete` moves with the IO type size:
  `X = 0xd8` for a hyper 0.14.29 plain-HTTP client, `0x120` for the HTTPS client (this harness; also `0x1523050`,
  `0x1762510` and `0x2a76af0` in #115), `0x138` for a hyper 0.14.29 server (`0x2a73f60` in #115).

## Open items

- `0x1523050` (10,690 B) differs from this body by one stack-slot order (mnemonic ratio 0.9969); not registered.
- `0x2a73f60` and `0x2a76af0`: hyper 0.14.29 server-only and HTTPS-client-only builds give the same layout
  (10,660 B and 10,707 B) but call two `tracing::Span::in_scope` closures out of line, which #115 inlines. The larger
  harness `RE-002-i3929-h2-hyper-vendor-wave2` (`bin_ext`) inlines them. Not registered.

## Reproduce

```
cd research/work-items/RE-002-node115-h2-prioritize-single-io/harness
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=../target-h2pc RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked
cd .. && python3 census.py --generate target-h2pc/release/deps && python3 census.py --verify && rm -rf target-h2pc
python3 tools/register_census_delta.py research/work-items/RE-002-node115-h2-prioritize-single-io
```
