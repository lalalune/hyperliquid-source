# Snapshot index to canonical key bytes

RE-009, Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Existing #7137 through #7140 recover the zero literal, nonzero split, two argument callbacks and their order. The [sign/width study](https://github.com/lalalune/hyperliquid-source/pull/3695) already describes the generic padding path, and the [sink study](https://github.com/lalalune/hyperliquid-source/pull/2463) describes the byte append. This packet joins those paths to this selected key and follows its default format options through the numeric padding helper and both concrete string sinks. The storage hub now exposes the forward normal-return projection. Tests also use the independently recovered [inverse parser](../../../src/node115-numeric-selector/README.md).

For descriptor C0 C0 00 the initialization at 0x16805a8 stores the qword 0x60000020 at formatter +0x10. Width at +0x14 is zero. Flag 0x200000 (plus) and 0x800000 (alternate) are clear. The numeric callback supplies unsigned-positive and a zero prefix length to the relative relocation at 0x64dfa00. Its target 0x167e9d0 selects the no-sign sentinel 0x110000 and takes the sufficient-width path. At 0x1686274..0x1686293 the sentinel and empty prefix skip both writes. The numeric writer then dispatches the exact digit span at table +0x18. The decimal pair table contains 00 through 99 in order. The preceding character callback takes the direct +0x20 sink for these flags and uses the original ASCII marker.

The string sink table selected at 0x141e4ad resolves +0x20 to 0x141e7e0 and +0x18 to 0x141e8f0. The former stores the one ASCII byte and publishes the new length. The latter copies the digit bytes to the existing end and adds their count. On successful capacity growth both paths rejoin the append. The outer formatter returns the accumulated descriptor. Thus zero emits PURR/USDC, nonzero indices below 100000000 emit @ plus the index, and larger indices emit # plus the unsigned difference. This covers successful writes only. Allocation failure and live snapshot contents remain outside the result.

Reproduce from the repository root, with Capstone 5.0.7 and a materialized target.

```sh
python3 -B research/work-items/RE-009-node115-snapshot-index-key-output/verify.py
cargo test --locked --offline --manifest-path src/node115-db/Cargo.toml --test snapshot_key
```

The static verifier checks indexed extents, exact operand paths, the callback relocations, descriptor bytes, all 100 digit pairs and corruption controls. The Rust fixtures use standard decimal formatting and the existing inverse parser as separate comparators. They include zero, both namespace edges, decimal length changes through twenty digits and the full u64 maximum. No captured code ran.
