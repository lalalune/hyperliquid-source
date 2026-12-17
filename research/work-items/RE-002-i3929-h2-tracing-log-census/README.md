# RE-002-i3929-h2-tracing-log-census

- **Issue**: `#3929` (node #115 unwind-start denominator growth, lower half of `.text`)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo build --release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `RUSTFLAGS="-C save-temps"`, `tikv-jemallocator 0.6.0`
- **Harness**: `harness/` (lib + bin): hyper 0.14.29 HTTP/2 client and server, h2 0.3.26, **tracing 0.1.41 with `features = ["log"]`**, tracing-core 0.1.34, **log 0.4.35 with `features = ["max_level_off"]`**, tokio 1.53.1, multi-layout `Vec::reserve` callers
- **Attribution**: `dependency = "vendored-crates"`, `component = "foundation"`, crate `h2 0.3.26` (MIT). No first-party credit, no gate change.
- **Claim status**: observation (static parsing and a local rebuild; the captured binary is never executed).

## Result

134 complete `.text` FDEs, all below the `.text` midpoint (`0x3c04e80`), none previously registered:
219,554 B, 196,493 raw-equal, every window relocation-qualified against one of 87 unique rebuilt
bodies (`bodies.bin`). 133 windows reference only `z_vendor/h2`, `z_vendor/http-0.2.12` or
`z_vendor/bytes` `core::panic::Location` records; one (`Prioritize::clear_pending_capacity`,
579 B) references none. Largest: `framed_read::decode_frame` `0x17855e0` (16,397 B),
`HeaderBlock::load` closure `0x1778e90` (9,359 B), `server::Peer::convert_poll_message`
`0x1792e10` (8,340 B), `Encoder<B>::buffer` `0x14e5f80`/`0x2a6e0e0`/`0x2a6f9c0` (6,362 B each),
`hpack::Decoder::decode` `0x177c2d0` (5,960 B).

## Build-context finding (observation, then inference)

- Observation: with tracing 0.1.44/0.1.45 the rebuilt `decode_frame` is 14,371 B and lacks every
  `"FieldSet corrupted (this is a bug)"` expect site that the target references (for example
  Location `framed_write.rs:210:20` in `0x14e5f80`). tracing 0.1.41 / tracing-core 0.1.34
  (the versions recorded elsewhere in this repository for #115) restores them.
- Observation: the target span prologue then stores a callsite metadata pointer loaded from `.data`
  (`0x64f0bf8`, `R_X86_64_RELATIVE` to `0x64133d8`) where tracing without `log` stores `0`
  (`Span::none()`). Enabling tracing `log` restores it but adds the `log` event path
  (decode_frame grows to 28,238 B). Adding log `max_level_off` removes that path and gives exact
  sizes and relocation-qualified bodies.
- Inference: the node was built with tracing `log` enabled and the log crate statically capped at
  `Off` (`max_level_off` or an equivalent `release_max_level_off` in a release build). This is a
  build-configuration inference from code shape, not an observed Cargo manifest.

## Exclusions and open items

- `<h2::share::SendStream<hyper::proto::h2::SendBuf<B>> as SendStreamExt>::send_eos_frame` matches
  four FDEs, but three reference `z_forks/hyper-fork/src/proto/h2/mod.rs:236` (a Hyperliquid fork,
  not crates.io), so every `hyper..` symbol is excluded from this h2 packet.
- `Prioritize::pop_frame` copies (10,690 / 11,148 / 11,153 B) still differ in size (rebuild
  9,317 B): their `B`/IO types are not yet identified. alloy-trie `HashBuilder::update`
  (`0x1441bc0`, `0x141ff10`, 21,668 B) contains the same tracing sites and is the next target.

## Reproduce

```
cd research/work-items/RE-002-i3929-h2-tracing-log-census/harness
CARGO_TARGET_DIR=/tmp/h2t RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked
cd .. && python3 census.py --generate /tmp/h2t/release/deps && python3 census.py --verify
python3 tools/register_census_delta.py research/work-items/RE-002-i3929-h2-tracing-log-census
```
