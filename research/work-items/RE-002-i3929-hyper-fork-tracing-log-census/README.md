# RE-002-i3929-hyper-fork-tracing-log-census

- **Issue**: `#3929` (node #115 unwind-start denominator growth, lower half of `.text`)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: rustc 1.95.0, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `RUSTFLAGS="-C save-temps"`, tikv-jemallocator 0.6.0
- **Harness**: `harness/`: crates.io **hyper 0.14.16** (the `z_forks/hyper-fork` base identified by `RE-002-node115-private-forks-provenance`), h2 0.3.26, tokio 1.53.1, tracing 0.1.41 `features = ["log"]`, tracing-core 0.1.34, log 0.4.35 `features = ["max_level_off"]`
- **Attribution**: `dependency = "vendored-crates"`, `component = "foundation"`, labelled `hyper 0.14.16`, following the `zfork_location_authenticated` tier of `RE-002-node115-zforks-thinlto-byte-matches`. No first-party credit, no gate change.
- **Claim status**: observation (static parsing and a local rebuild; the captured binary is never executed).

## Result

44 complete, previously unregistered `.text` FDEs below the `.text` midpoint: 75,985 B, 67,801
raw-equal, all relocation-qualified against 25 unique rebuilt bodies. Every row references at least
one `z_forks/hyper-fork/` Location and none references `z_vendor/hyper/`, so each copy belongs to the
fork, not to the vendored hyper. Largest: three `h1::Decoder::decode` copies (`0x15c3480`,
`0x16c83f0`, `0x2e2b790`, 7,945 B each), `h2::strip_connection_headers` (2,991 B), two
`WriteBuf<B>::buffer` copies (2,866 B).

## Fork line evidence

- Observation: the 148 fork Location records in these rows name statement lines of hyper 0.14.16,
  except `src/client/client.rs:800,807,810` (in `authority_form`, `0x2e93550`), which are 1 to 2 lines
  after the 0.14.16 `warn!`, `expect` and `unreachable!` sites, and `src/proto/h2/client.rs:179`, the
  `async fn conn_task` body brace (normal for generator resume panics).
- Inference: the fork inserted lines earlier in `client/client.rs` without changing the
  `authority_form` code generation; the bodies are equal once Location relocations are masked.
- The tracing 0.1.41 `log` + log `max_level_off` context is required for the same reason as in
  `RE-002-i3929-h2-tracing-log-census`.

## Reproduce

```
cd research/work-items/RE-002-i3929-hyper-fork-tracing-log-census/harness
CARGO_TARGET_DIR=/tmp/hft RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked
cd .. && python3 census.py --generate /tmp/hft/release/deps && python3 census.py --verify
python3 tools/register_census_delta.py research/work-items/RE-002-i3929-hyper-fork-tracing-log-census
```
