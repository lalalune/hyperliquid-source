# RE-002-i3929-hyper-fork-tls-tracing-log-census

- **Issue**: `#3929` (node #115 unwind-start denominator growth, lower half of `.text`)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Harness**: as `RE-002-i3929-hyper-fork-tracing-log-census` (hyper 0.14.16, tracing 0.1.41 `[log]`, log 0.4.35 `max_level_off`), plus **hyper-tls 0.5.0** (native-tls 0.2.18, openssl 0.10.82) and `Client<HttpsConnector<HttpConnector>, Body>` GET/POST paths. `hyper-tls-fork` is the base of `z_forks/hyper-tls-fork` per `RE-002-node115-zforks-thinlto-byte-matches`.
- **Attribution**: `dependency = "vendored-crates"`, `component = "foundation"`, labelled `hyper 0.14.16`; every row carries a `z_forks/hyper-fork/` Location and no `z_vendor/hyper/` Location. No first-party credit, no gate change.
- **Claim status**: observation (static parsing and a local rebuild; the captured binary is never executed).

## Result

18 more previously unregistered fork FDEs below the `.text` midpoint, 22,571 B (20,031 raw-equal),
all relocation-qualified against 10 unique bodies. They are the client pool instantiations that need
the HTTPS connector type: `Checkout<T>::poll` (`0x1721bf0`, 7,017 B), `Pool<T>::connecting` x2,
`IdleTask<T>::poll` x2, `Checkout<T>::drop` x2, `Conn::maybe_notify`, three
`Buffered::poll_read_from_io` copies and `SendRequest::send_request_retryable`.

## Open items

The largest remaining fork FDEs with tracing sites (`client/client.rs:196` futures at `0x2b0cc50`
18,818 B, `0x1737fc0`, `0x15c5390`; h1 dispatch at `0x14ddb10`, `0x2b05410`) still differ in
size, so the node request body or executor types differ from `hyper::Body` and the default executor.

## Reproduce

```
cd research/work-items/RE-002-i3929-hyper-fork-tls-tracing-log-census/harness
CARGO_TARGET_DIR=/tmp/hft2 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked
cd .. && python3 census.py --generate /tmp/hft2/release/deps && python3 census.py --verify
python3 tools/register_census_delta.py research/work-items/RE-002-i3929-hyper-fork-tls-tracing-log-census
```
