# Node #115: base http_client constructor (0x15a02d0) matched from Rust source

0x15a02d0 builds the node HTTPS client (its panic location is `base/src/http_client.rs` line 29, column
67). `harness/src/lib.rs` rebuilds it:

```rust
let mut http = HttpConnector::new();
http.enforce_http(false);
let tls = native_tls::TlsConnector::new().unwrap();
let mut https = HttpsConnector::from((http, tls.into()));
https.https_only(false);
let client = Client::builder()
    .pool_idle_timeout(None)
    .retry_canceled_requests(retry)
    .set_host(true)
    .build(https);
HttpClient { client, timeout_secs: 10.0, enabled: true }
```

The node links its own `z_forks/hyper-fork` and `z_forks/hyper-tls-fork`. `build.sh` reuses the
reconstruction from `RE-002-i3929-p01-hyper-fork-client`: crates.io hyper 0.14.16 with that packet
`hyper-fork.patch` (copied here) and an unchanged hyper-tls 0.5.0, plus native-tls 0.2.14 and openssl
0.10.73, rustc 1.95.0, ThinLTO, overflow checks, default codegen units. With that build `HttpClient::new` is
774 B like #115 0x15a02d0-0x15a05d6 and equal to it outside the 17 relocation fields. `match.py` binds 12
of them: `Builder::build` at 0x15c86f0, the `TlsConnectorBuilder` and `native_tls::Error` drops, the
allocator, `handle_alloc_error`, `unwrap_failed` and `panic_in_cleanup`. The 5 unbound are
`Arc::make_mut` (0x15ae6e0), `native_tls::imp::TlsConnector::new` (0x475c2e0), the `Arc::drop_slow`
GOT slot, the error vtable and the panic location, which have no registered windows or differ in path
text. `rebuilt.bin` holds the objects as compiled; no field is filled from the target.

## Limits

- `HttpClient` and its field names are chosen here; the bytes show the client followed by `10.0f64` and
  `true`, and the bool argument stored as `retry_canceled_requests` (the first `Config` byte).
- The source line is longer than this one (column 67 against 51 here), so the original spelling of the
  TLS line differs; the generated code does not depend on it.
- The probe also calls `enforce_http`, `TlsConnectorBuilder::build` and `Builder::build` from a second
  function, as the node does elsewhere; without it they are inlined.
- `controls.py`: dropping `set_host(true)`, `pool_idle_timeout(None)` or `https_only(false)` leaves
  774 B but changes the store order or a stored value, and does not match. Against crates.io
  hyper 0.14.29 the connector config is 0x20 B smaller (scratch run, not logged here).

## Reproduce

    ./build.sh OUT                 # prints OUT/release/deps
    python3 match.py --object OUT/release/deps
    python3 match.py --verify      # no build needed
    python3 controls.py SCRATCH

`offline.log` is the recorded output of these commands.
