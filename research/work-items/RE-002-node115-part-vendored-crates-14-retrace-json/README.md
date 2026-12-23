# RE-002 · RetraceLimit JSON reader, serde_json deserialize_enum inlined (part vendored-crates-14, #11389)

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reads of the node and compiler objects only; no node or probe binary was run.

## Result

Four complete .text FDEs of 626 bytes, newly registered in
[fp-p14-retrace-json.json](../../byte-windows/fp-p14-retrace-json.json) under component orderbook (as the
MessagePack RetraceLimit visitors in fp-orderbook.json), match one compiled body outside its 18
relocation fields:

| target | caller (TrailingStopOrder JSON reader, RE-006-json-orders-1ebf600) | raw-equal |
|---|---|---:|
| 0x2d37a80 | 0x1ec79d0 (Perp, lower group) | 555 |
| 0x2d37d00 | 0x1ed9550 (Spot, lower group) | 555 |
| 0x38cb5e0 | 0x4086e20 (Spot, upper group) | 561 |
| 0x38cb860 | 0x40bf270 (Perp, upper group) | 561 |

2,504 bytes, 2,232 raw-equal ([records.json](records.json), [bodies.bin](bodies.bin),
[offline.log](offline.log)). The 72 relocation operands are recorded; none is a constant or jump table.

## Observations

* Each function reads `{` or a string; a string goes to UnitVariantAccess::variant_seed, a map to
  VariantAccess::variant_seed. Variant 0 reads a number (deserialize_number) and returns tag 0, variant 1
  calls the market Px reader (0x269c7a0 in 0x2d37a80) and returns tag 1; tag 2 carries the error.
* The derive model is `enum RetraceLimit<M> { Pct(Decibps), Px(M::Px) }` with `struct Decibps(u64)`,
  the payload established for the MessagePack visitors by
  [RE-001-node115-residual-retrace](../RE-001-node115-residual-retrace/).

## Build and limits

The [state harness](../RE-008-fam-a-order-decoders/state/) of RE-008-fam-a-order-decoders is copied with
two changes from [plan.json](plan.json): `Pct(u64)` becomes `Pct(Decibps)` and
[decibps.rs](decibps.rs) is appended to book.rs. rustc 1.95.0, thin LTO, 16 codegen units, overflow
checks, `-C save-temps`; `--target x86_64-unknown-linux-gnu` with `-C linker=true` because only the
objects are read (packet.py option `target`). Build `a` uses the default features; build `s` adds the
feature `second`; all four targets select the same body of build `a`.

Control (`packet.py --rebuild DIR --plain`, the unchanged harness with `Pct(u64)`): the reader is 622
bytes and none of the four targets matches.

Limits: one compiled body is used for all four copies. The two Spot copies call the Spot Px reader in
the node, while the stored body records the reader of the instance it was compiled from; these call
fields are relocations and excluded from the comparison. 16 direct callees (serde_json error helpers,
the Px reader, the serde_json error drop) have other sizes in this build; the labels mark those
offsets. Field names and the wire names of the two variants are not established by these bytes.

## Replay

```sh
p=research/work-items/RE-002-node115-part-vendored-crates-14-retrace-json
python3 $p/packet.py                            # stored bodies against the node, negative controls
python3 $p/packet.py --rebuild NEWDIR           # rebuild (cargo cache); must equal the stored bodies
python3 $p/packet.py --rebuild NEWDIR --plain   # control build
python3 tools/run_tests.py --only tests/test_vendored_p14_retrace_json_115.py
```
