# RE-002-node115-h2-vendor-hyper-single-io

- **Issue**: #11389 (vendored-crates; functions from part p13, taken over by vendored-crates-p03)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo build --release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `CARGO_INCREMENTAL=0`, `RUSTFLAGS="-C save-temps"`, `tikv-jemallocator 0.6.0`
- **Harnesses** (hyper 0.14.29, h2 0.3.26, tracing 0.1.41 `[log]`, tracing-core 0.1.34, log 0.4.35 `max_level_off`, tokio 1.53.1):
  - `harness/server`: the harness of [RE-002-i3929-h2-tracing-log-census](../RE-002-i3929-h2-tracing-log-census/README.md)
    with `main` driving only `serve` (the hyper HTTP/2 server), and `codegen-units = 5` for the harness package
    (`[profile.release.package.hl_h2_probe]`; dependencies keep the default).
  - `harness/https-client`: the HTTPS-client-only harness of
    [RE-002-node115-h2-prioritize-single-io](../RE-002-node115-h2-prioritize-single-io/README.md) moved to hyper 0.14.29
    (hyper-tls 0.5.0). It gives no window here and is kept as a control.
- **Lanes**: `server-cgu5` (`harness/server` as committed), `server-cgu16` (same harness with
  `--config profile.release.package.hl_h2_probe.codegen-units=16`), `https-client`. The census tries lanes in that
  order and records the lane of each window.
- **Attribution**: `dependency = "vendored-crates"`, `component = "foundation"`, crate `h2 0.3.26` (MIT). No first-party credit, no gate change.
- **Claim status**: observation (static parsing and local rebuilds; the captured binary is never executed).

## Result

3 complete `.text` FDEs that had no window, 16,300 B, all relocation-qualified (14,925 B raw-equal outside
relocation fields; no whole-FDE raw-equal window), each Location-proven against `z_vendor/h2`:

| Target FDE | Bytes | Lane | Rebuilt symbol |
| --- | ---: | --- | --- |
| `0x2a73f60` | 11,148 | server-cgu5 | `h2::proto::streams::prioritize::Prioritize::poll_complete` (`pop_frame` and two `Span::in_scope` closures inlined) |
| `0x2a71440` | 2,467 | server-cgu5 | `h2::codec::framed_write::FramedWrite<T,B>::flush` |
| `0x2a7a110` | 2,685 | server-cgu16 | `h2::proto::streams::prioritize::Prioritize::reclaim_frame` |

Observation: `0x2a73f60` has one caller, `Streams::poll_complete` `0x249d740` (already registered,
`node115-i3929-hhw2-249d740`). Its IO-layout probe (`cmp dword ptr [r9 + 0x138], 4`) equals the hyper 0.14.29
server build. Inference: this copy serves an HTTP/2 server connection of the vendored hyper.

## Build-context finding (observation, then inference)

- Observation: with `main` driving only the server, every codegen-unit count of the harness package gives the server
  layout (`[r9 + 0x138]`), but only 5 units gives 11,148 B. At 6, 8, 24 and 32 units the function is 10,660 B and
  calls the two `tracing::Span::in_scope` closures out of line; other counts give other sizes (offline.log, sweep).
- Observation: the server `reclaim_frame` is 2,666 B at 5 units and 2,685 B (equal to `0x2a7a110`) at 16 units.
- Inference: the node's driver crate partitions these generic instances into codegen units differently from either
  build; 5 and 16 units are build devices that reproduce the node's inlining for these functions, not a claim about
  the node's `codegen-units` setting.

## Controls

`controls.py LABEL=DEPS_DIR ...` prints, for each build, the size of every `Prioritize::poll_complete` /
`pop_frame` and the first `cmp` operand of `poll_complete` (the IO-layout probe). offline.log records its
output for the three lanes and the codegen-unit sweep (scratch rebuilds of both harnesses at 2-32 units).

## Open items

- `0x2a76af0` (11,153 B, HTTPS-client layout `[r9 + 0x120]`): no count of the https-client harness gives 11,153 B
  (sweep). The target has an extra `lea rax, [r9 + 0x48]` spill near the start, so the IO type or caller differs.
- Copies already registered by others and not credited here: `0x2a79690` (`node115-i3929-p01hfn-2a79690`).

## Reproduce

```
cd research/work-items/RE-002-node115-h2-vendor-hyper-single-io
(cd harness/server && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=../../t-s5 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked)
(cd harness/server && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=../../t-s16 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked --config profile.release.package.hl_h2_probe.codegen-units=16)
(cd harness/https-client && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=../../t-tls RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked)
python3 census.py --generate server-cgu5=t-s5/release/deps server-cgu16=t-s16/release/deps https-client=t-tls/release/deps
python3 census.py --verify && rm -rf t-s5 t-s16 t-tls
cd ../../.. && python3 tools/register_census_delta.py research/work-items/RE-002-node115-h2-vendor-hyper-single-io
```
