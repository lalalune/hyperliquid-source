# RE-002-i3929-ruint-serde-census

- **Issue**: `#3929` (node #115 unwind-start denominator growth, lower half of `.text`)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Harness**: `harness/` (bin crate) serializing and deserializing alloy-primitives 1.6.1 / ruint 1.21.1 types (U8..U256, I256, FixedBytes 4..512, Address, Bloom, Bytes, untagged/flatten/map-key/Option/Vec wrappers) through serde_json 1.0.154 and rmp-serde 1.3.0 (serde 1.0.228); rustc 1.95.0, `opt-level=3`, `overflow-checks`, thin LTO, `-C save-temps`, tikv-jemallocator 0.6.0.
- **Attribution**: `dependency = "vendored-crates"`, `component = "foundation"`; crates alloy-primitives (40 windows), ruint (3). No first-party credit, no gate change.
- **Claim status**: observation (static parsing and a local rebuild; the captured binary is never executed).

## Result

43 previously unregistered `.text` FDEs, 7,659 B (6,560 raw-equal), every one a full-FDE-extent,
relocation-qualified match: alloy-primitives `FixedBytes`/`Bloom` serde visitors and deserializers,
ruint `ByteVisitor::visit_bytes`.
15 windows (2,298 B) lie below the `.text` midpoint 0x3c04e80, 28 (5,361 B) above. 4 are
Location-proven; the rest carry no Location reference (accepted because they contain no first-party
Location, the census rule used by the earlier i3929 packets). All numbers are in `offline.log`.

Three `StackString::write_str` copies the harness also reproduces were already registered
(`node115-ruint-writer-*`) and are not credited here, nor is the rmp-serde body at 0x3d17ca0 that `node115-deps-wave-copies-3d17ca0` registered first; this packet's `census.py` reads the byte-registry
shards when it excludes occupied FDEs.

## Version evidence

Target Locations `ruint/src/algorithms/mul.rs:73`, `string.rs:206`, `bytes.rs:257` name panic sites
(split_at_mut, a checked multiply, a checked decrement) in ruint 1.21.1 (logged), consistent with the
alloy-primitives 1.6.1 dependency pin (inference: exact version not otherwise proven).

## Negative result (not registered)

58 still-unregistered target FDEs reference `ruint/src/support/serde.rs:48` (the `Serialize for Uint`
unwrap). None is reproduced by this harness, though some extents coincide (logged). Inference: they are
instances for serializer types this harness does not build (first-party serializers or wrappers).

## Reproduce

```
cd research/work-items/RE-002-i3929-ruint-serde-census/harness
CARGO_TARGET_DIR=/tmp/rus RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked
cd .. && python3 census.py --generate /tmp/rus/release/deps && python3 census.py --verify
python3 tools/register_census_delta.py research/work-items/RE-002-i3929-ruint-serde-census
```
