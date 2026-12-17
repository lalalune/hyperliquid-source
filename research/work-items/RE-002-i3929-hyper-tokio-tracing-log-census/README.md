# RE-002-i3929-hyper-tokio-tracing-log-census

- **Issue**: `#3929` (node #115 unwind-start denominator growth, lower half of `.text`)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler and harness**: identical to `RE-002-i3929-h2-tracing-log-census` (rustc 1.95.0, thin LTO, overflow checks, `-C save-temps`; hyper 0.14.29, tokio 1.53.1, tracing 0.1.41 `features = ["log"]`, log 0.4.35 `max_level_off`). Only the crate classification differs.
- **Attribution**: `dependency = "vendored-crates"`, `component = "foundation"`. No first-party credit, no gate change.
- **Claim status**: observation (static parsing and a local rebuild; the captured binary is never executed).

## Result

18 complete, previously unregistered `.text` FDEs below the `.text` midpoint: 28,455 B, 25,146 raw-equal,
all relocation-qualified: 17 from crates.io `hyper 0.14.29` (`h1::Decoder::decode` `0x2e2d6a0`
8,702 B, `h2::strip_connection_headers` 2,991 B, `AddrIncoming::poll_accept` 2,877 B,
`Buffered::parse`, `WriteBuf::buffer` x2, `Encoder::encode`/`encode_and_end`, conn `State` helpers)
and one `tokio 1.53.1` `oneshot::Receiver<T>` future poll (394 B, no Location).

## Vendored hyper version

`RE-002-node115-zforks-thinlto-byte-matches` records the vendored hyper as 0.14.32. The target
Locations in these rows name hyper 0.14.29 statement lines instead (for example
`proto/h1/io.rs:208,228,240,248` are `debug!`/`warn!`/`trace!` calls in 0.14.29 and blank or brace
lines in 0.14.32; `io.rs:575,595` are `trace!` in 0.14.29). These rows are therefore labelled with the
0.14.29 version that was built.

## Fork guard

The target also links `z_forks/hyper-fork` (651 Location records). `z_forks/` is treated as
first-party here, so any body whose Locations reach the fork is rejected (33 candidates were), and
every `hyper` row must reference at least one `z_vendor/hyper/` Location. The `send_eos_frame`
copy at `0x2b917f0` (vendor hyper Location `proto/h2/mod.rs:237`) is not included: its
symbol owner is `h2::share::SendStream`, which this packet does not classify. It remains open.

## Reproduce

```
cd research/work-items/RE-002-i3929-hyper-tokio-tracing-log-census/harness
CARGO_TARGET_DIR=/tmp/h2t RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked
cd .. && python3 census.py --generate /tmp/h2t/release/deps && python3 census.py --verify
python3 tools/register_census_delta.py research/work-items/RE-002-i3929-hyper-tokio-tracing-log-census
```
