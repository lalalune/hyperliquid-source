# RE-002-i3929-h2-fork-tls-context-census

- **Issue**: `#3929` (node #115 unwind-start denominator growth, lower half of `.text`)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Harness**: the hyper 0.14.16 + hyper-tls 0.5.0 harness of `RE-002-i3929-hyper-fork-tls-tracing-log-census` (h2 0.3.26, tracing 0.1.41 `[log]`, tracing-core 0.1.34, log 0.4.35 `max_level_off`), classified for **h2** symbols only.
- **Attribution**: `dependency = "vendored-crates"`, `component = "foundation"`, crate `h2 0.3.26` (MIT). No first-party credit, no gate change.
- **Claim status**: observation (static parsing and a local rebuild; the captured binary is never executed).

## Result

9 previously unregistered `.text` FDEs below the `.text` midpoint, 15,373 B (13,744 raw-equal), all
relocation-qualified and Location-proven against `z_vendor/h2` (plus inlined `z_vendor/bytes`/`http`):
`DynStreams<B>::recv_reset`/`recv_data`, `Actions::reset_on_recv_stream_err`, `Recv::poll_complete`,
two `Counts::transition` instantiations, `Send::send_headers`/`send_trailers` and
`Settings::poll_send`. These h2 instantiations need the hyper 0.14.16 client/TLS type context; the
hyper 0.14.29 harness of `RE-002-i3929-h2-tracing-log-census` does not produce them. `hyper..`
symbols stay excluded as in that packet.

## Reproduce

```
cd research/work-items/RE-002-i3929-h2-fork-tls-context-census/harness
CARGO_TARGET_DIR=/tmp/hft2 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked
cd .. && python3 census.py --generate /tmp/hft2/release/deps && python3 census.py --verify
python3 tools/register_census_delta.py research/work-items/RE-002-i3929-h2-fork-tls-context-census
```
