# RE-008 · Multi-CGU exchange/orderbook decoders, TupleVisitor & IndexMap helpers (#3915/#3919/#3926)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tenth set of MessagePack decoders, checked with `census.py` of
RE-008-alt-state-decoders across `release` (16 CGU), `units8`, `units4`, and
`units1` profiles using the same 100% offline zero-registry `rustc 1.95.0`
harness (`[patch.crates-io]` -> `src/*/vendor/`).

## Observations

* Extends `census.py` vendored-crate attribution to include `serde_core`
  `TupleVisitor` deserializers and `indexmap`/`hashbrown`/`rustc_hash`
  collection helpers (all tagged honestly as `vendored-crates`).
* Captures additional ThinLTO codegen-unit merges across `units8`, `units4`,
  and `units1` profiles.

## Comparison

<!-- table -->
| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| vendored-crates | 165 | 62,326 | 57,852 |
| rust-core | 25 | 5,846 | 5,480 |
| rust-alloc | 5 | 2,419 | 2,266 |
| Total | 195 | 70,591 | 65,598 |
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
p=research/work-items/RE-008-alt-exchange-book-multi
export CARGO_TARGET_DIR=$PWD/work/target-alt-exch-multi RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && for f in release units8 units4 units1; do cargo +1.95.0 build --profile $f --offline --locked; done)
mkdir -p work/objs-alt-exch-multi
for f in release units8 units4 units1; do for o in $CARGO_TARGET_DIR/$f/deps/alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o; do b=$(basename $o); cp $o work/objs-alt-exch-multi/${b/_bin-/_bin-$f-}; done; done
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet $p --verify --rebuild work/objs-alt-exch-multi
python3 -B -m unittest -v tests/test_alt_state_decoders_115.py
```
