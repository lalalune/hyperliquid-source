# RE-002-node115-hyper-h1-single-io

- **Issue**: #11389 (vendored-crates; functions from part p13, taken over by vendored-crates-p03)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo build --release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `CARGO_INCREMENTAL=0`, `RUSTFLAGS="-C save-temps"`, `tikv-jemallocator 0.6.0`
- **Harness**: `harness/` is an unchanged copy of the two lanes of
  [RE-002-node115-h2-vendor-hyper-single-io](../RE-002-node115-h2-vendor-hyper-single-io/README.md): `server`
  (hyper 0.14.29 server only, driver crate `codegen-units = 5`) and `https-client` (hyper 0.14.29 + hyper-tls 0.5.0
  HTTPS client only), plus a third lane `http-client` added here: the https-client harness with `main` driving only
  `client_get` over plain HTTP. Pins: h2 0.3.26, futures-util 0.3.31, http 0.2.12, bytes 1.11.1, tokio 1.53.1, tracing 0.1.41 `[log]`,
  log 0.4.35 `max_level_off`.
- **Census**: `census.py` is that packet's census with one change: it admits `hyper`, `futures-util` and `http` symbols
  (the h2 packet admits only `h2` and skips every `hyper..` symbol). The method is unchanged: every complete
  `.text` FDE of #115 that has no window is compared with every function of the build of the same length; a match
  must be relocation-qualified (`tools/byte_progress.compare`) and every PC-relative Location it references must be
  a non-first-party one.
- **Attribution**: `dependency = "vendored-crates"`, `component = "foundation"`. No first-party credit, no gate change.
- **Claim status**: observation (static parsing and a local rebuild; the captured binary is never executed).

## Result

5 complete `.text` FDEs that had no window, 14,207 B, all relocation-qualified (12,895 B raw-equal outside
relocation fields; no whole-FDE raw-equal window), each Location-proven:

| Target FDE | Bytes | Raw-equal | Lane | Rebuilt symbol | Locations referenced in #115 |
| --- | ---: | ---: | --- | --- | --- |
| `0x2b000d0` | 2,184 | 1,942 | server-cgu5 | `hyper::proto::h1::role::parse_headers` | `z_vendor/hyper/src/proto/h1/role.rs`, std |
| `0x2e5cab0` | 9,338 | 8,575 | server-cgu5 | `<hyper::proto::h1::role::Server as Http1Transaction>::parse` | `z_vendor/hyper`, `z_vendor/bytes`, `z_vendor/http-0.2.12` |
| `0x17550f0` | 559 | 483 | https-client | `<futures_util::future::Either<A,B> as Future>::poll` | `z_vendor/h2/src/client.rs:1355`, `z_forks/hyper-fork/src/proto/h2/client.rs:149` |
| `0x2cec670` | 559 | 483 | https-client | same body as `0x17550f0` | same |
| `0x156bca0` | 1,567 | 1412 | http-client | `http::header::map::Entry<T>::or_insert_with` | `z_vendor/http-0.2.12/src/header/map.rs`, `z_forks/hyper-fork` |

## Observation, then inference

- Observation: the two `Either::poll` copies and `Entry::or_insert_with` (`0x156bca0`) reference a Location in `z_forks/hyper-fork/src/proto/h2/client.rs`, while
  the rebuilt body is from upstream hyper 0.14.29. The bytes outside relocation fields are equal.
- Inference: in the node this `Either` is instantiated with the h2 client connection future of the hyper fork. The
  window labels say so; the code is a futures-util generic, not first-party.
- Observation: `0x2b000d0` and `0x2e5cab0` reference only `z_vendor/hyper` (0.14.29 by its panic locations),
  `z_vendor/bytes`, `z_vendor/http-0.2.12` and std Locations.

## Not matched here

- The larger hyper functions of p13 (`0x2b05410` 17,153 B and `0x2b018e0` 15,139 B, both next to
  `parse_headers`) have no function of equal length in either linked lane binary (`nm -S`). The nearest hyper
  function is `<role::Client as Http1Transaction>::parse`, 14,361 B in the https-client lane; the server lane has
  none above 12,106 B (`<role::Server as Http1Transaction>::encode`). Not investigated further.

## Reproduce

```
cd research/work-items/RE-002-node115-hyper-h1-single-io
(cd harness/server && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=../../t-s5 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked)
(cd harness/https-client && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=../../t-tls RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked)
(cd harness/http-client && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=../../t-http RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked)
python3 census.py --generate server-cgu5=t-s5/release/deps https-client=t-tls/release/deps http-client=t-http/release/deps
python3 census.py --verify && rm -rf t-s5 t-tls t-http
cd ../../.. && python3 tools/register_census_delta.py research/work-items/RE-002-node115-hyper-h1-single-io
```
`offline.log` is the raw log of these commands (build output paths shown as `<tmp>`).
