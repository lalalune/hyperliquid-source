# RE-008 · Exchange and orderbook rmp_serde MessagePack reader instantiations (#3915/#3919/#3926)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Ninth set of MessagePack decoders, checked with `census.py` of
RE-008-alt-state-decoders using the same 100% offline zero-registry
`rustc 1.95.0` harness as `RE-008-alt-exchange-book-records`.

## Observations

Fixes `census.py` v0-mangling crate-disambiguator stripping (`\[[0-9a-f]{1,16}\]`
instead of fixed `{16}`), because Rust v0 disambiguators omit leading hex zeros
(e.g. `rmp_serde[47f5390e286b2be]` has 15 hex digits). With all crate hashes
stripped cleanly, the remaining operand-verified `rmp_serde::decode::Deserializer`
and visitor instantiations from the exchange/orderbook harness match directly.

## Comparison

<!-- table -->
| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| vendored-crates | 181 | 354,558 | 335,674 |
| Total | 181 | 354,558 | 335,674 |
<!-- /table -->

First-party windows are credited only where `#115` operands or error helper
texts carry the record's own struct/variant name (`helper_texts` in
`census.py`). Library/dependency instantiations (`vendored-crates`, `rust-core`,
`rust-alloc`) are tagged separately as dependencies.

## Inference and limits

* Relocation fields stay masked. Dependency-tagged windows do not identify
  the node's type arguments. No progress gate changes.

## Replay from the repository root

```sh
p=research/work-items/RE-008-alt-exchange-book-rmp
export CARGO_TARGET_DIR=$PWD/work/target-alt-exch-book-rmp RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && cargo +1.95.0 build --release --offline --locked)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet $p --verify --rebuild $CARGO_TARGET_DIR/release/deps
python3 -B -m unittest -v tests/test_alt_state_decoders_115.py
```
